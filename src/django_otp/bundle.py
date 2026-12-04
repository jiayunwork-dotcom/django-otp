"""
Atomic multi-device token verification.

:func:`verify_token_bundle` verifies tokens against several of a user's
devices as a single all-or-nothing operation: either every credential is
accepted and all of the resulting state changes are committed together, or
none of the correct tokens are consumed and the devices keep their original
state (apart from throttle failures recorded against devices that were
permitted to verify but received a wrong token).
"""

from contextlib import suppress

from django.db import transaction
from django.utils import timezone

from .models import Device


def _validate_min_devices(min_devices):
    if not isinstance(min_devices, int) or isinstance(min_devices, bool):
        raise ValueError("min_devices must be an integer")
    if min_devices < 2:
        raise ValueError("min_devices must be at least 2")


def _validate_credentials(credentials):
    """
    Normalize the bundle credentials into a list of non-empty string pairs.

    :raises ValueError: If the credentials are malformed in any way or
        contain a repeated device id.
    """
    if isinstance(credentials, (str, bytes)) or not isinstance(
        credentials, (list, tuple)
    ):
        raise ValueError("credentials must be a list of (persistent_id, token) pairs")

    normalized = []
    seen_ids = set()
    for pair in credentials:
        if isinstance(pair, (str, bytes)) or not isinstance(pair, (list, tuple)):
            raise ValueError("each credential must be a (persistent_id, token) pair")
        if len(pair) != 2:
            raise ValueError(
                "each credential must contain exactly a persistent id and a token"
            )

        persistent_id, token = pair
        if (not isinstance(persistent_id, str)) or (not persistent_id):
            raise ValueError("persistent ids must be non-empty strings")
        if (not isinstance(token, str)) or (not token):
            raise ValueError("tokens must be non-empty strings")

        if persistent_id in seen_ids:
            raise ValueError(
                "duplicate persistent id in credentials: {0}".format(persistent_id)
            )
        seen_ids.add(persistent_id)
        normalized.append((persistent_id, token))

    return normalized


def _load_bundle_device(persistent_id, bundle_models):
    """
    Load a confirmed device for verification, locked against concurrent
    verifications.

    Only the three device types supported by bundle verification are
    returned; anything else (unknown ids, other plugin devices, unconfirmed
    devices) resolves to ``None``.
    """
    with suppress(ValueError, LookupError, AttributeError):
        device = Device.from_persistent_id(persistent_id, for_verify=True)
        if (
            (device is not None)
            and isinstance(device, bundle_models)
            and device.confirmed
        ):
            return device
    return None


def verify_token_bundle(user, credentials, *, min_devices=2):
    """
    Verify a bundle of tokens against several of ``user``'s devices
    atomically.

    Each credential is a ``(persistent_id, token)`` pair of non-empty
    strings. Only confirmed :class:`~django_otp.plugins.otp_static.models.StaticDevice`,
    :class:`~django_otp.plugins.otp_hotp.models.HOTPDevice` and
    :class:`~django_otp.plugins.otp_totp.models.TOTPDevice` objects belonging
    to ``user`` participate; a missing, foreign or unconfirmed device, or a
    device of another type, fails the whole bundle.

    Verification is all-or-nothing. If every device accepts its token, all of
    the effects are committed together (static tokens consumed, HOTP
    counters and TOTP water levels advanced, throttling cleared and
    last-used times updated) and the verified device ids are returned in the
    order the credentials were supplied. Otherwise this returns ``None`` and
    every correct token and device state is preserved; a single failed
    verification is recorded against each device that was permitted to
    verify but rejected its token, while throttled and unlisted devices are
    not written at all.

    A single timestamp is captured before any verification happens and used
    for the TOTP time steps, throttle decisions and the writes, so the whole
    group is judged against one clock reading.

    :param user: The user supplying the tokens.
    :type user: :class:`~django.contrib.auth.models.User`

    :param credentials: A list of ``(persistent_id, token)`` pairs.
    :type credentials: list[(str, str)]

    :param int min_devices: The minimum number of credentials required. Must
        be an integer of at least 2.

    :returns: The verified devices' persistent ids in credential order, or
        ``None`` if the bundle did not verify as a whole.
    :rtype: list[str] or ``None``

    :raises ValueError: If an argument is malformed: ``min_devices`` must be
        an integer of at least 2 and the credentials must be a list of
        non-empty ``(str, str)`` pairs with unique device ids.
    """
    from django_otp.plugins.otp_hotp.models import HOTPDevice
    from django_otp.plugins.otp_static.models import StaticDevice
    from django_otp.plugins.otp_totp.models import TOTPDevice

    _validate_min_devices(min_devices)
    credentials = _validate_credentials(credentials)

    if len(credentials) < min_devices:
        raise ValueError(
            "at least {0} devices are required; got {1}".format(
                min_devices, len(credentials)
            )
        )

    bundle_models = (StaticDevice, HOTPDevice, TOTPDevice)

    # One clock reading for the whole group: TOTP steps, throttle checks and
    # the committed timestamps all use it.
    now = timezone.now()

    with transaction.atomic():
        entries = []
        for persistent_id, token in credentials:
            device = _load_bundle_device(persistent_id, bundle_models)
            if (device is None) or (device.user_id != user.pk):
                return None
            entries.append((persistent_id, device, token))

        verified_devices = []
        failed_devices = []
        for persistent_id, device, token in entries:
            verified, allowed = device.verify_bundle_token(token, now)
            if verified:
                verified_devices.append((persistent_id, device))
            else:
                if allowed:
                    failed_devices.append(device)
                # Keep checking the remaining devices so that every device
                # that received a wrong token records its own failure.

        if failed_devices:
            for device in failed_devices:
                device.throttle_increment(commit=True, now=now)
            return None

        for _, device in verified_devices:
            device.commit_bundle_verification(now)

        return [persistent_id for persistent_id, _ in verified_devices]
