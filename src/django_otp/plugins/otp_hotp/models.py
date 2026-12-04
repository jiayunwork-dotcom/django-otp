from base64 import b32encode
from binascii import unhexlify
from urllib.parse import quote, urlencode

from django.conf import settings
from django.db import models
from django.db.models import F
from django.utils import timezone

from django_otp.models import Device, ThrottlingMixin, TimestampMixin
from django_otp.oath import _validate_resync_args, hotp
from django_otp.util import hex_validator, random_hex


def default_key():
    return random_hex(20)


def key_validator(value):
    return hex_validator()(value)


class HOTPDevice(TimestampMixin, ThrottlingMixin, Device):
    """
    A generic HOTP :class:`~django_otp.models.Device`. The model fields mostly
    correspond to the arguments to :func:`django_otp.oath.hotp`. They all have
    sensible defaults, including the key, which is randomly generated.

    .. attribute:: key

        *CharField*: A hex-encoded secret key of up to 40 bytes. (Default: 20
        random bytes)

    .. attribute:: digits

        *PositiveSmallIntegerField*: The number of digits to expect from the
        token generator (6 or 8). (Default: 6)

    .. attribute:: tolerance

        *PositiveSmallIntegerField*: The number of missed tokens to tolerate.
        (Default: 5)

    .. attribute:: counter

        *BigIntegerField*: The next counter value to expect. (Initial: 0)

    """

    key = models.CharField(
        max_length=80,
        validators=[key_validator],
        default=default_key,
        help_text="A hex-encoded secret key of up to 40 bytes.",
    )
    digits = models.PositiveSmallIntegerField(
        choices=[(6, 6), (8, 8)],
        default=6,
        help_text="The number of digits to expect in a token.",
    )
    tolerance = models.PositiveSmallIntegerField(
        default=5, help_text="The number of missed tokens to tolerate."
    )
    counter = models.BigIntegerField(
        default=0, help_text="The next counter value to expect."
    )

    class Meta(Device.Meta):
        verbose_name = "HOTP device"

    @property
    def bin_key(self):
        """
        The secret key as a binary string.
        """
        return unhexlify(self.key.encode())

    def verify_token(self, token):
        verify_allowed, _ = self.verify_is_allowed()
        if not verify_allowed:
            return False

        try:
            token = int(token)
        except Exception:
            verified = False
        else:
            key = self.bin_key

            for counter in range(self.counter, self.counter + self.tolerance + 1):
                if hotp(key, counter, self.digits) == token:
                    verified = True
                    self.counter = counter + 1
                    self.throttle_reset(commit=False)
                    self.set_last_used_timestamp(commit=False)
                    self.save()
                    break
            else:
                verified = False

        if not verified:
            self.throttle_increment(commit=True)

        return verified

    def verify_bundle_token(self, token, now):
        """
        A side-effect-free variant of :meth:`verify_token` used by
        :func:`~django_otp.verify_token_bundle`.

        This applies the same throttle check and counter search as
        :meth:`verify_token`, but stages the new counter on this instance
        without writing; :meth:`commit_bundle_verification` persists it only
        if every device in the group verifies.

        :returns: ``(verified, allowed)``: whether ``token`` matched and
            whether verification was permitted at all.
        :rtype: (bool, bool)
        """
        verify_allowed, _ = self.verify_is_allowed(now=now)
        if not verify_allowed:
            return False, False

        try:
            token = int(token)
        except Exception:
            return False, True

        key = self.bin_key
        for counter in range(self.counter, self.counter + self.tolerance + 1):
            if hotp(key, counter, self.digits) == token:
                self.counter = counter + 1
                return True, True

        return False, True

    def commit_bundle_verification(self, now):
        """
        Persist the counter advanced by a successful
        :meth:`verify_bundle_token`, clear throttling and record the
        last-used time.
        """
        self.throttle_reset(commit=False, now=now)
        self.set_last_used_timestamp(commit=False, now=now)
        self.save()

    def get_throttle_factor(self):
        return getattr(settings, 'OTP_HOTP_THROTTLE_FACTOR', 1)

    def resync(self, tokens, *, min_tokens=2, window=100, commit=True):
        """
        Recover the device's counter from a run of consecutive tokens.

        This is the explicit recovery path for a prover whose counter has been
        reset: the user reports several tokens in the order they were generated
        (oldest first) and we look for the unique starting counter among the
        next ``window`` counters at or after the current :attr:`counter` for
        which the whole run is consecutive.

        :param tokens: An iterable of tokens, oldest first, in the same format
            accepted by :meth:`verify_token`.
        :param int min_tokens: The minimum number of tokens required.
        :param int window: The number of candidate starting counters to search,
            beginning with the current :attr:`counter`.
        :param bool commit: Pass ``False`` to update this instance in memory
            without saving it.

        :rtype: bool

        On success, :attr:`counter` is set to one past the last used token,
        throttling is reset and :attr:`last_used_at` is updated. On failure,
        :attr:`counter` is unchanged and the failure is counted against
        throttling, as with a failed :meth:`verify_token`. With ``commit=False``
        the failure is only recorded on this instance and nothing is written to
        the database.

        Tokens are only searched for at or after the current :attr:`counter`,
        so tokens that have already been consumed cannot be replayed through
        this method.

        If two callers race to resync the same device, the first to commit
        wins and the second is treated as a failed attempt.

        :raises ValueError: If a parameter or token is invalid, or if more than
            one starting counter would explain the tokens.

        """
        tokens = _validate_resync_args(tokens, min_tokens, window)

        key = self.bin_key
        count = len(tokens)

        matches = []
        for start in range(self.counter, self.counter + window):
            if all(
                hotp(key, start + i, self.digits) == tokens[i] for i in range(count)
            ):
                matches.append(start)

        if not matches:
            self._resync_failed(commit=commit)
            return False

        if len(matches) > 1:
            raise ValueError(
                "tokens are ambiguous: {0} starting counters match".format(len(matches))
            )

        new_counter = matches[0] + count
        last_used_at = timezone.now()

        if commit:
            updated = (
                type(self)
                .objects.filter(pk=self.pk, counter=self.counter)
                .update(
                    counter=new_counter,
                    throttling_failure_timestamp=None,
                    throttling_failure_count=0,
                    last_used_at=last_used_at,
                )
            )
            if not updated:
                # Another resync (or verification) got there first.
                self._resync_failed(commit=True)
                return False

        self.counter = new_counter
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
        The issuer is taken from :setting:`OTP_HOTP_ISSUER`, if available.

        """
        label = self.user.get_username()
        params = {
            'secret': b32encode(self.bin_key),
            'algorithm': 'SHA1',
            'digits': self.digits,
            'counter': self.counter,
        }
        urlencoded_params = urlencode(params)

        issuer = getattr(settings, 'OTP_HOTP_ISSUER', None)
        if callable(issuer):
            issuer = issuer(self)
        if isinstance(issuer, str) and (issuer != ''):
            issuer = issuer.replace(':', '')
            label = '{}:{}'.format(issuer, label)
            urlencoded_params += '&issuer={}'.format(
                quote(issuer)
            )  # encode issuer as per RFC 3986, not quote_plus

        url = 'otpauth://hotp/{}?{}'.format(quote(label), urlencoded_params)

        return url
