from datetime import timedelta
import json
from threading import Thread
from unittest import mock

from freezegun import freeze_time

from django.db import connection, transaction
from django.test import skipUnlessDBFeature
from django.test.utils import override_settings
from django.utils import timezone

from django_otp import oath, verify_token_bundle
from django_otp.forms import OTPTokenForm
from django_otp.oath import hotp
from django_otp.plugins.otp_static.models import StaticDevice, StaticToken
from django_otp.plugins.otp_totp.models import TOTPDevice

from .test_utils import TestCase, TransactionTestCase


@override_settings(
    OTP_STATIC_THROTTLE_FACTOR=0,
    OTP_HOTP_THROTTLE_FACTOR=0,
    OTP_TOTP_THROTTLE_FACTOR=0,
    OTP_TOTP_SYNC=False,
)
class VerifyTokenBundleTestCase(TestCase):
    def setUp(self):
        self.alice = self.create_user('alice', 'password')
        self.bob = self.create_user('bob', 'password')

        self.static = self.alice.staticdevice_set.create(name='static')
        self.static.token_set.create(token='alpha')
        self.static.token_set.create(token='beta')

        self.hotp = self.alice.hotpdevice_set.create(
            name='hotp',
            key='d2e8a68036f68960b1c30532bb6c56da5934d879',
            digits=6,
            tolerance=1,
            counter=0,
        )

        self.totp = self.alice.totpdevice_set.create(
            name='totp',
            key='2a2bbba1092ffdd25a328ad1a0a5f5d61d7aacc4',
            step=30,
            t0=0,
            digits=6,
            tolerance=1,
            drift=0,
            last_t=-1,
        )

        # A second static device lets us exercise duplicate device types.
        self.static2 = self.alice.staticdevice_set.create(name='static2')
        self.static2.token_set.create(token='gamma')

        # Devices belonging to another user must never be usable by alice.
        self.bob_device = self.bob.staticdevice_set.create(name='bobs')
        self.bob_device.token_set.create(token='bob-token')

        # An unconfirmed device is not eligible either.
        self.unconfirmed = self.alice.staticdevice_set.create(
            name='unconfirmed', confirmed=False
        )
        self.unconfirmed.token_set.create(token='delta')

    def credentials(self, *pairs):
        return [(device.persistent_id, token) for device, token in pairs]

    def totp_token(self):
        return str(oath.totp(self.totp.bin_key, self.totp.step, self.totp.t0))

    def hotp_token(self):
        return str(hotp(self.hotp.bin_key, self.hotp.counter, self.hotp.digits))

    #
    # Argument validation
    #

    def test_min_devices_must_be_integer(self):
        credentials = self.credentials((self.static, 'alpha'), (self.static2, 'gamma'))
        for value in (1, 0, -1, 2.0, '2', None, True):
            with self.subTest(value=value), self.assertRaises(ValueError):
                verify_token_bundle(self.alice, credentials, min_devices=value)

    def test_too_few_credentials_raises(self):
        with self.assertRaises(ValueError):
            verify_token_bundle(self.alice, self.credentials((self.static, 'alpha')))

    def test_custom_min_devices(self):
        three = self.credentials(
            (self.static, 'alpha'),
            (self.static2, 'gamma'),
            (self.hotp, self.hotp_token()),
        )
        with self.assertRaises(ValueError):
            verify_token_bundle(self.alice, three[:2], min_devices=3)

        verified = verify_token_bundle(self.alice, three, min_devices=3)
        self.assertEqual(verified, [pair[0] for pair in three])

    def test_malformed_credentials_raise(self):
        good = self.credentials((self.static, 'alpha'), (self.static2, 'gamma'))
        malformed = [
            None,
            'not-a-list',
            (('otp_static.staticdevice/1', 'alpha'),),
            [('otp_static.staticdevice/1',)],
            [('otp_static.staticdevice/1', 'alpha', 'extra')],
            [('otp_static.staticdevice/1', 42)],
            [('otp_static.staticdevice/1', '')],
            [('', 'alpha')],
            [(42, 'alpha')],
            [{'otp_static.staticdevice/1': 'alpha'}],
            [('otp_static.staticdevice/1', b'alpha')],
        ]
        for credentials in malformed:
            with self.subTest(credentials=credentials), self.assertRaises(ValueError):
                verify_token_bundle(self.alice, credentials)

        # Sanity check: the well-formed equivalent does not raise.
        self.assertIsNotNone(verify_token_bundle(self.alice, good))

    def test_duplicate_device_ids_raise(self):
        pid = self.static.persistent_id
        with self.assertRaises(ValueError):
            verify_token_bundle(
                self.alice,
                [(pid, 'alpha'), (pid, 'beta')],
            )

    #
    # Success paths
    #

    def test_successful_bundle_commits_all_devices(self):
        credentials = self.credentials(
            (self.static, 'alpha'),
            (self.hotp, self.hotp_token()),
            (self.totp, self.totp_token()),
        )

        with freeze_time() as frozen_time:
            now = timezone.now()
            verified = verify_token_bundle(self.alice, credentials)
            frozen_time.tick()

        self.assertEqual(verified, [pair[0] for pair in credentials])

        # Static token consumed.
        self.assertFalse(StaticToken.objects.filter(token='alpha').exists())
        self.assertTrue(StaticToken.objects.filter(token='beta').exists())

        # HOTP counter advanced.
        self.hotp.refresh_from_db()
        self.assertEqual(self.hotp.counter, 1)

        # TOTP water level advanced and last-used time recorded at `now`.
        self.totp.refresh_from_db()
        self.assertGreater(self.totp.last_t, -1)
        self.assertEqual(self.totp.last_used_at, now)
        self.assertEqual(self.hotp.last_used_at, now)
        self.static.refresh_from_db()
        self.assertEqual(self.static.last_used_at, now)

    def test_successful_bundle_returns_ids_in_input_order(self):
        credentials = self.credentials(
            (self.totp, self.totp_token()),
            (self.static, 'alpha'),
            (self.hotp, self.hotp_token()),
        )

        verified = verify_token_bundle(self.alice, credentials)

        self.assertEqual(verified, [pair[0] for pair in credentials])

    def test_two_static_devices_in_one_bundle(self):
        credentials = self.credentials((self.static, 'alpha'), (self.static2, 'gamma'))

        verified = verify_token_bundle(self.alice, credentials)

        self.assertEqual(verified, [pair[0] for pair in credentials])
        self.assertFalse(StaticToken.objects.filter(token='alpha').exists())
        self.assertFalse(StaticToken.objects.filter(token='gamma').exists())

    def test_hotp_tolerance_window_advances_counter(self):
        # A token one step ahead must move the counter past it, exactly like
        # the single-device verify_token() would.
        token = str(hotp(self.hotp.bin_key, 1, self.hotp.digits))
        credentials = self.credentials((self.hotp, token), (self.static, 'alpha'))

        self.assertIsNotNone(verify_token_bundle(self.alice, credentials))

        self.hotp.refresh_from_db()
        self.assertEqual(self.hotp.counter, 2)

    def test_totp_drift_is_synced_when_enabled(self):
        with self.settings(OTP_TOTP_SYNC=True):
            self.totp.tolerance = 2
            # Token one step in the future should sync drift to +1.
            future_t = (timezone.now().timestamp() // self.totp.step) + 1
            token = str(
                hotp(
                    self.totp.bin_key,
                    int(future_t) + self.totp.drift,
                    self.totp.digits,
                )
            )
            credentials = self.credentials((self.totp, token), (self.static, 'alpha'))

            self.assertIsNotNone(verify_token_bundle(self.alice, credentials))

        self.totp.refresh_from_db()
        self.assertEqual(self.totp.drift, 1)

    def test_success_clears_throttling(self):
        self.static.throttling_failure_count = 3
        self.static.throttling_failure_timestamp = timezone.now()
        self.static.save()

        credentials = self.credentials((self.static, 'alpha'), (self.static2, 'gamma'))

        self.assertIsNotNone(verify_token_bundle(self.alice, credentials))

        self.static.refresh_from_db()
        self.assertEqual(self.static.throttling_failure_count, 0)
        self.assertIsNone(self.static.throttling_failure_timestamp)

    #
    # Failure atomicity
    #

    def test_one_wrong_token_rolls_back_everything(self):
        good_static = 'alpha'
        good_hotp = self.hotp_token()

        credentials = self.credentials(
            (self.static, good_static),
            (self.hotp, good_hotp),
            (self.totp, '000000'),
        )

        self.assertIsNone(verify_token_bundle(self.alice, credentials))

        # The correct token on the first device was not consumed.
        self.static.refresh_from_db()
        self.assertTrue(StaticToken.objects.filter(token='alpha').exists())

        # The HOTP counter did not move.
        self.hotp.refresh_from_db()
        self.assertEqual(self.hotp.counter, 0)

        # TOTP water level did not move.
        self.totp.refresh_from_db()
        self.assertEqual(self.totp.last_t, -1)
        self.assertIsNone(self.totp.last_used_at)

    def test_failed_bundle_can_be_retried(self):
        credentials = self.credentials((self.static, 'alpha'), (self.hotp, 'wrong'))

        self.assertIsNone(verify_token_bundle(self.alice, credentials))

        retry = self.credentials((self.static, 'alpha'), (self.hotp, self.hotp_token()))
        self.assertIsNotNone(verify_token_bundle(self.alice, retry))
        self.assertFalse(StaticToken.objects.filter(token='alpha').exists())

    def test_unknown_device_id_returns_none_and_changes_nothing(self):
        credentials = [
            ('otp_static.staticdevice/9999', 'alpha'),
            (self.static2.persistent_id, 'gamma'),
        ]

        self.assertIsNone(verify_token_bundle(self.alice, credentials))
        self.assertTrue(StaticToken.objects.filter(token='gamma').exists())

    def test_foreign_device_returns_none(self):
        credentials = [
            (self.bob_device.persistent_id, 'bob-token'),
            (self.static2.persistent_id, 'gamma'),
        ]

        self.assertIsNone(verify_token_bundle(self.alice, credentials))
        self.assertTrue(StaticToken.objects.filter(device=self.bob_device).exists())

    def test_unconfirmed_device_returns_none(self):
        credentials = [
            (self.unconfirmed.persistent_id, 'delta'),
            (self.static2.persistent_id, 'gamma'),
        ]

        self.assertIsNone(verify_token_bundle(self.alice, credentials))
        self.assertTrue(StaticToken.objects.filter(token='delta').exists())
        self.assertTrue(StaticToken.objects.filter(token='gamma').exists())

    def test_unlisted_devices_are_not_written(self):
        # A third device not mentioned in the bundle must be untouched even
        # when the bundle fails.
        credentials = self.credentials((self.static, 'alpha'), (self.hotp, 'wrong'))
        before = (
            self.static2.throttling_failure_count,
            self.static2.throttling_failure_timestamp,
        )

        self.assertIsNone(verify_token_bundle(self.alice, credentials))

        self.static2.refresh_from_db()
        self.assertEqual(
            (
                self.static2.throttling_failure_count,
                self.static2.throttling_failure_timestamp,
            ),
            before,
        )

    #
    # Throttling semantics on failure
    #

    @override_settings(OTP_STATIC_THROTTLE_FACTOR=1, OTP_HOTP_THROTTLE_FACTOR=1)
    def test_wrong_token_records_failure_but_throttled_device_does_not(self):
        with freeze_time() as frozen_time:
            now = timezone.now()

            # Throttle the HOTP device before the bundle.
            self.hotp.throttling_failure_count = 2
            self.hotp.throttling_failure_timestamp = now
            self.hotp.save()

            credentials = self.credentials(
                (self.static, 'wrong-static'),
                (self.hotp, self.hotp_token()),
            )

            self.assertIsNone(verify_token_bundle(self.alice, credentials))

            self.static.refresh_from_db()
            self.assertEqual(self.static.throttling_failure_count, 1)
            self.assertEqual(self.static.throttling_failure_timestamp, now)

            # The throttled device was not permitted to verify, so it does not
            # record another failure and the correct token is not consumed.
            self.hotp.refresh_from_db()
            self.assertEqual(self.hotp.throttling_failure_count, 2)
            self.assertEqual(self.hotp.counter, 0)

            frozen_time.tick()

    @override_settings(OTP_STATIC_THROTTLE_FACTOR=1)
    def test_all_permitted_wrong_devices_record_failures(self):
        with freeze_time() as frozen_time:
            now = timezone.now()
            credentials = self.credentials(
                (self.static, 'wrong-one'), (self.static2, 'wrong-two')
            )

            self.assertIsNone(verify_token_bundle(self.alice, credentials))

            for device in (self.static, self.static2):
                device.refresh_from_db()
                self.assertEqual(device.throttling_failure_count, 1)
                self.assertEqual(device.throttling_failure_timestamp, now)

            # And nothing was consumed.
            self.assertEqual(
                StaticToken.objects.filter(
                    device__in=(self.static, self.static2)
                ).count(),
                3,
            )
            frozen_time.tick()

    #
    # Single-timestamp semantics
    #

    def test_one_timestamp_governs_totp_and_writes(self):
        with freeze_time() as frozen_time:
            now = timezone.now()
            with mock.patch(
                'django_otp.bundle.timezone.now', wraps=timezone.now
            ) as spied_now:
                verify_token_bundle(
                    self.alice,
                    self.credentials(
                        (self.totp, self.totp_token()), (self.static, 'alpha')
                    ),
                )
            # Exactly one reading is captured inside the bundle module.
            self.assertEqual(spied_now.call_count, 1)

            self.static.refresh_from_db()
            self.totp.refresh_from_db()
            self.assertEqual(self.static.last_used_at, now)
            self.assertEqual(self.totp.last_used_at, now)
            frozen_time.tick()

    def test_totp_token_rejected_after_step_rollover_uses_one_reading(self):
        # The whole group is evaluated against one instant: advancing the
        # clock afterwards cannot change the verdict.
        with freeze_time() as frozen_time:
            token = self.totp_token()
            credentials = self.credentials((self.totp, token), (self.static, 'alpha'))
            self.assertIsNotNone(verify_token_bundle(self.alice, credentials))
            frozen_time.tick(30)

        self.totp.refresh_from_db()
        # The same step token can't be reused because last_t advanced.
        self.assertIsNone(
            verify_token_bundle(
                self.alice,
                self.credentials((self.totp, token), (self.static2, 'gamma')),
            )
        )


@override_settings(
    OTP_STATIC_THROTTLE_FACTOR=0,
    OTP_HOTP_THROTTLE_FACTOR=0,
    OTP_TOTP_THROTTLE_FACTOR=0,
    OTP_TOTP_SYNC=False,
)
class OTPTokenFormBundleTestCase(TestCase):
    def setUp(self):
        self.alice = self.create_user('alice', 'password')

        self.static = self.alice.staticdevice_set.create()
        self.static.token_set.create(token='one')
        self.static.token_set.create(token='two')

        self.totp = self.alice.totpdevice_set.create(t0=0)

    def payload(self, pairs):
        return json.dumps([[device.persistent_id, token] for device, token in pairs])

    def totp_token(self):
        return str(oath.totp(self.totp.bin_key, self.totp.step, self.totp.t0))

    def test_successful_bundle_form(self):
        data = {
            'otp_tokens': self.payload(
                ((self.static, 'one'), (self.totp, self.totp_token()))
            )
        }
        form = OTPTokenForm(self.alice, data=data, min_devices=2)

        self.assertTrue(form.is_valid(), form.errors)
        self.assertEqual(
            form.cleaned_data['otp_verified_devices'],
            [self.static.persistent_id, self.totp.persistent_id],
        )

    def test_missing_field_errors_on_otp_tokens(self):
        form = OTPTokenForm(self.alice, data={}, min_devices=2)

        self.assertFalse(form.is_valid())
        self.assertIn('otp_tokens', form.errors)

    def test_invalid_json_errors_on_otp_tokens(self):
        form = OTPTokenForm(self.alice, data={'otp_tokens': 'not-json'}, min_devices=2)

        self.assertFalse(form.is_valid())
        self.assertEqual(form.errors['otp_tokens'].as_data()[0].code, 'invalid_bundle')

    def test_malformed_structure_errors_on_otp_tokens(self):
        for payload in ('42', '"a string"', '[1, 2, 3]', '[["only-one"]]'):
            with self.subTest(payload=payload):
                form = OTPTokenForm(
                    self.alice, data={'otp_tokens': payload}, min_devices=2
                )
                self.assertFalse(form.is_valid())
                self.assertIn('otp_tokens', form.errors)

    def test_duplicate_ids_error_on_otp_tokens(self):
        data = {
            'otp_tokens': json.dumps(
                [[self.static.persistent_id, 'one'], [self.static.persistent_id, 'two']]
            )
        }
        form = OTPTokenForm(self.alice, data=data, min_devices=2)

        self.assertFalse(form.is_valid())
        self.assertEqual(form.errors['otp_tokens'].as_data()[0].code, 'invalid_bundle')

    def test_wrong_token_errors_and_preserves_state(self):
        data = {
            'otp_tokens': self.payload(((self.static, 'one'), (self.totp, '000000')))
        }
        form = OTPTokenForm(self.alice, data=data, min_devices=2)

        self.assertFalse(form.is_valid())
        self.assertEqual(form.errors['otp_tokens'].as_data()[0].code, 'invalid_token')
        self.assertTrue(StaticToken.objects.filter(token='one').exists())

    def test_bad_min_devices_is_form_error(self):
        data = {
            'otp_tokens': self.payload(
                ((self.static, 'one'), (self.totp, self.totp_token()))
            )
        }
        form = OTPTokenForm(self.alice, data=data, min_devices=1)

        self.assertFalse(form.is_valid())
        self.assertEqual(form.errors['otp_tokens'].as_data()[0].code, 'invalid_bundle')

    def test_single_token_form_unchanged(self):
        # No min_devices: the legacy field set and flow are preserved.
        form = OTPTokenForm(
            self.alice,
            None,
            {'otp_device': self.static.persistent_id, 'otp_token': 'one'},
        )

        self.assertTrue(form.is_valid(), form.errors)
        self.assertNotIn('otp_tokens', form.fields)
        self.assertEqual(self.alice.otp_device, self.static)

    def test_bundle_mode_removes_legacy_fields(self):
        form = OTPTokenForm(self.alice, data={}, min_devices=2)

        self.assertNotIn('otp_device', form.fields)
        self.assertNotIn('otp_token', form.fields)
        self.assertNotIn('otp_challenge', form.fields)
        self.assertIn('otp_tokens', form.fields)

    def test_min_devices_threshold_is_enforced_by_form(self):
        data = {
            'otp_tokens': self.payload(
                ((self.static, 'one'), (self.totp, self.totp_token()))
            )
        }

        # Two credentials no longer satisfy a threshold of three.
        form = OTPTokenForm(self.alice, data=data, min_devices=3)
        self.assertFalse(form.is_valid())
        self.assertIn('otp_tokens', form.errors)
        self.assertTrue(StaticToken.objects.filter(token='one').exists())

    @override_settings(OTP_STATIC_THROTTLE_FACTOR=1)
    def test_fixed_timestamp_governs_throttle_judgement(self):
        # A failure recorded at `now` throttles immediately at the same
        # timestamp, but becomes allowed once the supplied clock moves past
        # the back-off delay.
        with freeze_time() as frozen_time:
            now = timezone.now()
            self.static.verify_token('bogus')
            self.static.refresh_from_db()

            allowed_at_now, _ = self.static.verify_is_allowed(now=now)
            self.assertFalse(allowed_at_now)

            frozen_time.tick(delta=timedelta(seconds=1.1))
            allowed_later, _ = self.static.verify_is_allowed(now=timezone.now())
            self.assertTrue(allowed_later)


@skipUnlessDBFeature('has_select_for_update')
@override_settings(
    OTP_STATIC_THROTTLE_FACTOR=0,
    OTP_HOTP_THROTTLE_FACTOR=0,
    OTP_TOTP_THROTTLE_FACTOR=0,
)
class BundleConcurrencyTestCase(TransactionTestCase):
    def setUp(self):
        self.alice = self.create_user('alice', 'password')

        self.static = self.alice.staticdevice_set.create()
        self.static.token_set.create(token='shared-static')

        self.totp = self.alice.totpdevice_set.create(t0=0)

    def credentials(self):
        token = str(oath.totp(self.totp.bin_key, self.totp.step, self.totp.t0))
        return [
            (self.static.persistent_id, 'shared-static'),
            (self.totp.persistent_id, token),
        ]

    def test_overlapping_bundles_cannot_consume_twice(self):
        class BundleThread(Thread):
            def __init__(inner_self, user, credentials):
                super().__init__()
                inner_self.user = user
                inner_self.credentials = credentials
                inner_self.verified = None

            def run(inner_self):
                inner_self.verified = verify_token_bundle(
                    inner_self.user, inner_self.credentials
                )
                connection.close()

        threads = [BundleThread(self.alice, self.credentials()) for _ in range(8)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()

        successes = [t for t in threads if t.verified is not None]
        self.assertEqual(len(successes), 1)

        # The single static token is gone exactly once.
        self.assertFalse(StaticToken.objects.filter(token='shared-static').exists())

        self.totp.refresh_from_db()
        self.assertGreater(self.totp.last_t, -1)

    def test_bundle_races_single_device_verify_token(self):
        class SingleVerifyThread(Thread):
            def __init__(inner_self, user, device_id, token):
                super().__init__()
                inner_self.user = user
                inner_self.device_id = device_id
                inner_self.token = token
                inner_self.verified = None

            def run(inner_self):
                from django_otp import verify_token

                inner_self.verified = verify_token(
                    inner_self.user, inner_self.device_id, inner_self.token
                )
                connection.close()

        class BundleThread(Thread):
            def __init__(inner_self, user, credentials):
                super().__init__()
                inner_self.user = user
                inner_self.credentials = credentials
                inner_self.verified = None

            def run(inner_self):
                inner_self.verified = verify_token_bundle(
                    inner_self.user, inner_self.credentials
                )
                connection.close()

        static_thread = SingleVerifyThread(
            self.alice, self.static.persistent_id, 'shared-static'
        )
        bundle_thread = BundleThread(self.alice, self.credentials())

        static_thread.start()
        bundle_thread.start()
        static_thread.join()
        bundle_thread.join()

        outcomes = [
            static_thread.verified is not None,
            bundle_thread.verified is not None,
        ]
        # Exactly one side consumes the token; never both, never a partial
        # bundle (the bundle only succeeds as a whole).
        self.assertEqual(sum(outcomes), 1)
        self.assertFalse(StaticToken.objects.filter(token='shared-static').exists())

    def test_concurrent_modification_is_judged_on_fresh_state(self):
        # If another call advances the HOTP counter first, the bundle sees
        # the updated counter instead of erroring.
        hotp_device = self.alice.hotpdevice_set.create(
            key='d2e8a68036f68960b1c30532bb6c56da5934d879',
            digits=6,
            tolerance=1,
            counter=0,
        )
        first_token = str(hotp(hotp_device.bin_key, 0, hotp_device.digits))
        second_token = str(hotp(hotp_device.bin_key, 1, hotp_device.digits))

        # Simulate a concurrent advance committed just before our bundle.
        with transaction.atomic():
            hotp_device.verify_token(first_token)
        hotp_device.refresh_from_db()
        self.assertEqual(hotp_device.counter, 1)

        credentials = [
            (self.static.persistent_id, 'shared-static'),
            (hotp_device.persistent_id, second_token),
        ]
        verified = verify_token_bundle(self.alice, credentials)

        self.assertIsNotNone(verified)
        hotp_device.refresh_from_db()
        self.assertEqual(hotp_device.counter, 2)


@override_settings(
    OTP_STATIC_THROTTLE_FACTOR=0,
    OTP_TOTP_THROTTLE_FACTOR=0,
)
class BundleLockSimulationTestCase(TestCase):
    """
    Deterministic, database-agnostic check of the row-locking protocol that
    underpins the threaded :class:`BundleConcurrencyTestCase` (which only runs
    on databases supporting ``SELECT ... FOR UPDATE``).

    A second verification attempt against the same static token, performed
    after the first transaction has committed, must observe the consumed
    state rather than consume the token a second time.
    """

    def setUp(self):
        self.alice = self.create_user('alice', 'password')
        self.first = self.alice.staticdevice_set.create(name='first')
        self.first.token_set.create(token='shared')
        self.second = self.alice.totpdevice_set.create(t0=0)

    def test_token_consumed_by_one_bundle_is_unavailable_to_the_next(self):
        def credentials():
            token = str(
                oath.totp(self.second.bin_key, self.second.step, self.second.t0)
            )
            return [
                (self.first.persistent_id, 'shared'),
                (self.second.persistent_id, token),
            ]

        first = verify_token_bundle(self.alice, credentials())
        self.assertIsNotNone(first)
        self.assertFalse(StaticToken.objects.filter(token='shared').exists())

        # Replaying the exact same bundle must fail and leave the TOTP device
        # at the water level set by the first (successful) bundle.
        water_level = TOTPDevice.objects.get(pk=self.second.pk).last_t
        self.assertIsNone(verify_token_bundle(self.alice, credentials()))
        self.assertEqual(TOTPDevice.objects.get(pk=self.second.pk).last_t, water_level)

    def test_partial_group_is_never_committed(self):
        # A wrong TOTP token means neither device may commit, even though the
        # static half matched.
        result = verify_token_bundle(
            self.alice,
            [
                (self.first.persistent_id, 'shared'),
                (self.second.persistent_id, '000000'),
            ],
        )

        self.assertIsNone(result)
        self.assertTrue(StaticToken.objects.filter(token='shared').exists())
        self.assertEqual(TOTPDevice.objects.get(pk=self.second.pk).last_t, -1)


@override_settings(
    OTP_STATIC_THROTTLE_FACTOR=0,
    OTP_HOTP_THROTTLE_FACTOR=0,
    OTP_TOTP_THROTTLE_FACTOR=0,
)
class BundleDatabaseErrorTestCase(TestCase):
    def setUp(self):
        self.alice = self.create_user('alice', 'password')
        self.static = self.alice.staticdevice_set.create()
        self.static.token_set.create(token='one')
        self.static2 = self.alice.staticdevice_set.create()
        self.static2.token_set.create(token='two')

    def test_database_error_rolls_back_the_whole_group(self):
        credentials = [
            (self.static.persistent_id, 'one'),
            (self.static2.persistent_id, 'two'),
        ]

        original_save = StaticDevice.save
        target_pk = self.static2.pk

        def failing_save(device, *args, **kwargs):
            if device.pk == target_pk:
                raise RuntimeError("simulated database failure")
            return original_save(device, *args, **kwargs)

        # Fail on the second device's write; the first must roll back too.
        with mock.patch.object(
            StaticDevice, 'save', autospec=True, side_effect=failing_save
        ):
            with self.assertRaises(RuntimeError):
                verify_token_bundle(self.alice, credentials)

        self.assertTrue(StaticToken.objects.filter(token='one').exists())
        self.assertTrue(StaticToken.objects.filter(token='two').exists())
        for device in (self.static, self.static2):
            device.refresh_from_db()
            self.assertEqual(device.throttling_failure_count, 0)
            self.assertIsNone(device.last_used_at)
