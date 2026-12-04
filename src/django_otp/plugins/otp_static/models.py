from base64 import b32encode
from os import urandom

from django.conf import settings
from django.db import models

from django_otp.models import Device, ThrottlingMixin, TimestampMixin


class StaticDevice(TimestampMixin, ThrottlingMixin, Device):
    """
    A static :class:`~django_otp.models.Device` simply consists of random
    tokens shared by the database and the user.

    These are frequently used as emergency tokens in case a user's normal
    device is lost or unavailable. They can be consumed in any order; each
    token will be removed from the database as soon as it is used.

    This model has no fields of its own, but serves as a container for
    :class:`StaticToken` objects.

    .. attribute:: token_set

        The RelatedManager for our tokens.

    """

    def get_throttle_factor(self):
        return getattr(settings, 'OTP_STATIC_THROTTLE_FACTOR', 1)

    def verify_token(self, token):
        verify_allowed, _ = self.verify_is_allowed()
        if verify_allowed:
            match = self.token_set.filter(token=token).first()
            if match is not None:
                match.delete()
                self.throttle_reset(commit=False)
                self.set_last_used_timestamp(commit=False)
                self.save()
            else:
                self.throttle_increment()
        else:
            match = None

        return match is not None

    def verify_bundle_token(self, token, now):
        """
        A side-effect-free variant of :meth:`verify_token` used by
        :func:`~django_otp.verify_token_bundle`.

        This performs the same checks against the current database state,
        including the throttle policy, but stages every change on this
        instance instead of writing anything. The matched
        :class:`StaticToken` is locked for the duration of the surrounding
        transaction and only removed by :meth:`commit_bundle_verification`,
        so a failed group leaves every device and token untouched.

        :returns: ``(verified, allowed)``: whether ``token`` matched and
            whether verification was permitted at all.
        :rtype: (bool, bool)
        """
        verify_allowed, _ = self.verify_is_allowed(now=now)
        if not verify_allowed:
            return False, False

        # The row lock is held until the enclosing transaction ends, which
        # prevents two concurrent verifications from consuming the same token.
        match = self.token_set.select_for_update().filter(token=token).first()
        if match is None:
            return False, True

        self._bundle_static_token = match
        return True, True

    def commit_bundle_verification(self, now):
        """
        Apply the effects staged by a successful
        :meth:`verify_bundle_token`: consume the matched static token, clear
        throttling and record the last-used time.
        """
        self._bundle_static_token.delete()
        self.throttle_reset(commit=False, now=now)
        self.set_last_used_timestamp(commit=False, now=now)
        self.save()


class StaticToken(models.Model):
    """
    A single token belonging to a :class:`StaticDevice`.

    .. attribute:: device

        *ForeignKey*: A foreign key to :class:`StaticDevice`.

    .. attribute:: token

        *CharField*: A random string up to 16 characters.
    """

    device = models.ForeignKey(
        StaticDevice, related_name='token_set', on_delete=models.CASCADE
    )
    token = models.CharField(max_length=16, db_index=True)

    @staticmethod
    def random_token():
        """
        Returns a new random string that can be used as a static token.

        :rtype: str

        """
        return b32encode(urandom(5)).decode('utf-8').lower()
