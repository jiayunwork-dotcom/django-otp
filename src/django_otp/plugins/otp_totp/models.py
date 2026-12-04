from base64 import b32encode
from binascii import unhexlify
import time
from urllib.parse import quote, urlencode

from django.conf import settings
from django.db import models
from django.db.models import F
from django.utils import timezone

from django_otp.models import Device, ThrottlingMixin, TimestampMixin
from django_otp.oath import TOTP, _validate_resync_args
from django_otp.util import hex_validator, random_hex


def default_key():
    return random_hex(20)


def key_validator(value):
    return hex_validator()(value)


class TOTPDevice(TimestampMixin, ThrottlingMixin, Device):
    """
    A generic TOTP :class:`~django_otp.models.Device`. The model fields mostly
    correspond to the arguments to :func:`django_otp.oath.totp`. They all have
    sensible defaults, including the key, which is randomly generated.

    .. attribute:: key

        *CharField*: A hex-encoded secret key of up to 40 bytes. (Default: 20
        random bytes)

    .. attribute:: step

        *PositiveSmallIntegerField*: The time step in seconds. (Default: 30)

    .. attribute:: t0

        *BigIntegerField*: The Unix time at which to begin counting steps.
        (Default: 0)

    .. attribute:: digits

        *PositiveSmallIntegerField*: The number of digits to expect in a token
        (6 or 8).  (Default: 6)

    .. attribute:: tolerance

        *PositiveSmallIntegerField*: The number of time steps in the past or
        future to allow. For example, if this is 1, we'll accept any of three
        tokens: the current one, the previous one, and the next one. (Default:
        1)

    .. attribute:: drift

        *SmallIntegerField*: The number of time steps the prover is known to
        deviate from our clock.  If :setting:`OTP_TOTP_SYNC` is ``True``, we'll
        update this any time we match a token that is not the current one.
        (Default: 0)

    .. attribute:: last_t

        *BigIntegerField*: The time step of the last verified token. To avoid
        verifying the same token twice, this will be updated on each successful
        verification. Only tokens at a higher time step will be verified
        subsequently. (Default: -1)

    """

    key = models.CharField(
        max_length=80,
        validators=[key_validator],
        default=default_key,
        help_text="A hex-encoded secret key of up to 40 bytes.",
    )
    step = models.PositiveSmallIntegerField(
        default=30, help_text="The time step in seconds."
    )
    t0 = models.BigIntegerField(
        default=0, help_text="The Unix time at which to begin counting steps."
    )
    digits = models.PositiveSmallIntegerField(
        choices=[(6, 6), (8, 8)],
        default=6,
        help_text="The number of digits to expect in a token.",
    )
    tolerance = models.PositiveSmallIntegerField(
        default=1, help_text="The number of time steps in the past or future to allow."
    )
    drift = models.SmallIntegerField(
        default=0,
        help_text="The number of time steps the prover is known to deviate from our clock.",
    )
    last_t = models.BigIntegerField(
        default=-1,
        help_text="The t value of the latest verified token. The next token must be at a higher time step.",
    )

    class Meta(Device.Meta):
        verbose_name = "TOTP device"

    @property
    def bin_key(self):
        """
        The secret key as a binary string.
        """
        return unhexlify(self.key.encode())

    def verify_token(self, token):
        OTP_TOTP_SYNC = getattr(settings, 'OTP_TOTP_SYNC', True)

        verify_allowed, _ = self.verify_is_allowed()
        if not verify_allowed:
            return False

        try:
            token = int(token)
        except Exception:
            verified = False
        else:
            key = self.bin_key

            totp = TOTP(key, self.step, self.t0, self.digits, self.drift)
            totp.time = time.time()

            verified = totp.verify(token, self.tolerance, self.last_t + 1)
            if verified:
                self.last_t = totp.t()
                if OTP_TOTP_SYNC:
                    self.drift = totp.drift
                self.throttle_reset(commit=False)
                self.set_last_used_timestamp(commit=False)
                self.save()

        if not verified:
            self.throttle_increment(commit=True)

        return verified

    def verify_bundle_token(self, token, now):
        """
        A side-effect-free variant of :meth:`verify_token` used by
        :func:`~django_otp.verify_token_bundle`.

        This applies the same throttle check and time-step rules as
        :meth:`verify_token`, including the ``last_t`` replay guard and the
        :setting:`OTP_TOTP_SYNC` drift behaviour, but evaluates everything at
        the fixed ``now`` timestamp and stages any changes on this instance
        without writing. :meth:`commit_bundle_verification` persists them
        only if every device in the group verifies.

        :returns: ``(verified, allowed)``: whether ``token`` matched and
            whether verification was permitted at all.
        :rtype: (bool, bool)
        """
        OTP_TOTP_SYNC = getattr(settings, 'OTP_TOTP_SYNC', True)

        verify_allowed, _ = self.verify_is_allowed(now=now)
        if not verify_allowed:
            return False, False

        try:
            token = int(token)
        except Exception:
            return False, True

        key = self.bin_key

        totp = TOTP(key, self.step, self.t0, self.digits, self.drift)
        totp.time = now.timestamp()

        verified = totp.verify(token, self.tolerance, self.last_t + 1)
        if verified:
            self.last_t = totp.t()
            if OTP_TOTP_SYNC:
                self.drift = totp.drift

        return verified, True

    def commit_bundle_verification(self, now):
        """
        Persist the water level (and any drift) staged by a successful
        :meth:`verify_bundle_token`, clear throttling and record the
        last-used time.
        """
        self.throttle_reset(commit=False, now=now)
        self.set_last_used_timestamp(commit=False, now=now)
        self.save()

    def get_throttle_factor(self):
        return getattr(settings, 'OTP_TOTP_THROTTLE_FACTOR', 1)

    def resync(self, tokens, *, min_tokens=3, window=100, commit=True):
        """
        Recover the device's clock drift from a run of consecutive tokens.

        This is the explicit recovery path for a prover whose clock has drifted
        beyond :attr:`tolerance`. The user reports several tokens in the order
        they were generated (oldest first); we look for the unique drift within
        ``drift ± window`` steps that puts the whole run on consecutive time
        steps ending at the current one.

        :param tokens: An iterable of tokens, oldest first, in the same format
            accepted by :meth:`verify_token`.
        :param int min_tokens: The minimum number of tokens required.
        :param int window: The number of steps on either side of the current
            drift to search.
        :param bool commit: Pass ``False`` to update this instance in memory
            without saving it.

        :rtype: bool

        On success, :attr:`drift` and :attr:`last_t` are updated (even if
        :setting:`OTP_TOTP_SYNC` is ``False``), throttling is reset and
        :attr:`last_used_at` is updated. On failure, none of those change and
        the failure is counted against throttling, as with a failed
        :meth:`verify_token`. With ``commit=False`` the failure is only
        recorded on this instance and nothing is written to the database.

        The run must end after :attr:`last_t`; tokens that have already been
        used cannot be replayed through this method.

        If two callers race to resync the same device, the first to commit
        wins and the second is treated as a failed attempt.

        :raises ValueError: If a parameter or token is invalid, or if more than
            one drift value would explain the tokens.

        """
        tokens = _validate_resync_args(tokens, min_tokens, window)

        totp = TOTP(self.bin_key, self.step, self.t0, self.digits, self.drift)
        totp.time = time.time()

        last_t = totp.resync(tokens, min_tokens=min_tokens, window=window)

        if (last_t is None) or (last_t <= self.last_t):
            # No match, or the run has already been consumed.
            self._resync_failed(commit=commit)
            return False

        drift = totp.drift
        last_used_at = timezone.now()

        if commit:
            updated = (
                type(self)
                .objects.filter(pk=self.pk, last_t=self.last_t)
                .update(
                    drift=drift,
                    last_t=last_t,
                    throttling_failure_timestamp=None,
                    throttling_failure_count=0,
                    last_used_at=last_used_at,
                )
            )
            if not updated:
                # Another resync (or verification) got there first.
                self._resync_failed(commit=True)
                return False

        self.drift = drift
        self.last_t = last_t
        self.throttling_failure_timestamp = None
        self.throttling_failure_count = 0
        self.last_used_at = last_used_at

        return True

    def _resync_failed(self, commit):
        if commit:
            failure_timestamp = timezone.now()
            type(self).objects.filter(pk=self.pk).update(
                throttling_failure_timestamp=failure_timestamp,
                throttling_failure_count=F('throttling_failure_count') + 1,
            )
            self.throttling_failure_timestamp = failure_timestamp
            self.throttling_failure_count += 1
        else:
            self.throttle_increment(commit=False)

    @property
    def config_url(self):
        """
        A URL for configuring Google Authenticator or similar.

        See https://github.com/google/google-authenticator/wiki/Key-Uri-Format.
        The issuer is taken from :setting:`OTP_TOTP_ISSUER`, if available.
        The image (for e.g. FreeOTP) is taken from :setting:`OTP_TOTP_IMAGE`, if available.

        """
        label = str(self.user.get_username())
        params = {
            'secret': b32encode(self.bin_key),
            'algorithm': 'SHA1',
            'digits': self.digits,
            'period': self.step,
        }
        urlencoded_params = urlencode(params)

        issuer = self._read_str_from_settings('OTP_TOTP_ISSUER')
        if issuer:
            issuer = issuer.replace(':', '')
            label = '{}:{}'.format(issuer, label)
            urlencoded_params += '&issuer={}'.format(
                quote(issuer)
            )  # encode issuer as per RFC 3986, not quote_plus

        image = self._read_str_from_settings('OTP_TOTP_IMAGE')
        if image:
            urlencoded_params += "&image={}".format(quote(image, safe=':/'))

        url = 'otpauth://totp/{}?{}'.format(quote(label), urlencoded_params)

        return url

    def _read_str_from_settings(self, key):
        val = getattr(settings, key, None)
        if callable(val):
            val = val(self)
        if isinstance(val, str) and (val != ''):
            return val
        return None
