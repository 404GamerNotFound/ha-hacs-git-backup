"""Config flow for Git Backup."""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

import voluptuous as vol
from homeassistant import config_entries
from homeassistant.config_entries import ConfigFlowResult
from homeassistant.helpers import selector

from .client import (
    GitAuthenticationError,
    GitBackupError,
    GitNotInstalledError,
    GitPermissionError,
    async_verify_remote,
    normalize_remote_url,
    remote_identity,
)
from .const import (
    CONF_ACCESS_TOKEN,
    CONF_ENCRYPTION_PASSWORD,
    CONF_ENCRYPTION_PASSWORD_CONFIRM,
    CONF_REMOTE_URL,
    CONF_USERNAME,
    DOMAIN,
    MIN_PASSWORD_LENGTH,
)


def _secret_selector() -> selector.TextSelector:
    return selector.TextSelector(
        selector.TextSelectorConfig(type=selector.TextSelectorType.PASSWORD)
    )


def _schema(defaults: Mapping[str, Any] | None = None) -> vol.Schema:
    defaults = defaults or {}
    remote_url_key = vol.Required(CONF_REMOTE_URL)
    if CONF_REMOTE_URL in defaults:
        remote_url_key = vol.Required(
            CONF_REMOTE_URL, default=defaults[CONF_REMOTE_URL]
        )
    return vol.Schema(
        {
            remote_url_key: selector.TextSelector(),
            vol.Optional(
                CONF_USERNAME, default=defaults.get(CONF_USERNAME, "")
            ): selector.TextSelector(),
            vol.Optional(CONF_ACCESS_TOKEN): _secret_selector(),
            vol.Required(CONF_ENCRYPTION_PASSWORD): _secret_selector(),
            vol.Required(CONF_ENCRYPTION_PASSWORD_CONFIRM): _secret_selector(),
        }
    )


class GitBackupConfigFlow(config_entries.ConfigFlow, domain=DOMAIN):
    """Handle a config flow for Git Backup."""

    VERSION = 1

    async def async_step_user(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        """Link a Git remote."""
        errors: dict[str, str] = {}
        if user_input is not None:
            try:
                remote_url = normalize_remote_url(user_input[CONF_REMOTE_URL])
            except ValueError:
                errors[CONF_REMOTE_URL] = "invalid_remote_url"
            else:
                password = user_input[CONF_ENCRYPTION_PASSWORD]
                if len(password) < MIN_PASSWORD_LENGTH:
                    errors[CONF_ENCRYPTION_PASSWORD] = "password_too_short"
                elif password != user_input[CONF_ENCRYPTION_PASSWORD_CONFIRM]:
                    errors[CONF_ENCRYPTION_PASSWORD_CONFIRM] = "password_mismatch"

                if not errors:
                    try:
                        remote_data = await async_verify_remote(
                            remote_url,
                            user_input.get(CONF_USERNAME),
                            user_input.get(CONF_ACCESS_TOKEN),
                        )
                    except GitAuthenticationError:
                        errors[CONF_ACCESS_TOKEN] = "invalid_auth"
                    except GitPermissionError:
                        errors["base"] = "insufficient_permissions"
                    except GitNotInstalledError:
                        errors["base"] = "git_not_installed"
                    except GitBackupError:
                        errors["base"] = "cannot_connect"
                    else:
                        identity = remote_identity(remote_url)
                        await self.async_set_unique_id(identity.lower())
                        self._abort_if_unique_id_configured()
                        return self.async_create_entry(
                            title=f"Git Backup ({remote_data['display_name']})",
                            data={
                                CONF_REMOTE_URL: remote_url,
                                CONF_USERNAME: user_input.get(CONF_USERNAME, ""),
                                CONF_ACCESS_TOKEN: user_input.get(
                                    CONF_ACCESS_TOKEN, ""
                                ),
                                CONF_ENCRYPTION_PASSWORD: password,
                            },
                        )

        return self.async_show_form(
            step_id="user", schema=_schema(user_input), errors=errors
        )

    async def async_step_reauth(
        self, entry_data: Mapping[str, Any]
    ) -> ConfigFlowResult:
        """Start token reauthentication."""
        return await self.async_step_reauth_confirm()

    async def async_step_reauth_confirm(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        """Replace expired or revoked Git credentials."""
        errors: dict[str, str] = {}
        entry = self._get_reauth_entry()
        if user_input is not None:
            try:
                await async_verify_remote(
                    entry.data[CONF_REMOTE_URL],
                    user_input.get(CONF_USERNAME),
                    user_input.get(CONF_ACCESS_TOKEN),
                )
            except GitAuthenticationError:
                errors[CONF_ACCESS_TOKEN] = "invalid_auth"
            except GitPermissionError:
                errors["base"] = "insufficient_permissions"
            except GitNotInstalledError:
                errors["base"] = "git_not_installed"
            except GitBackupError:
                errors["base"] = "cannot_connect"
            else:
                return self.async_update_reload_and_abort(
                    entry,
                    data_updates={
                        CONF_USERNAME: user_input.get(CONF_USERNAME, ""),
                        CONF_ACCESS_TOKEN: user_input.get(CONF_ACCESS_TOKEN, ""),
                    },
                )

        return self.async_show_form(
            step_id="reauth_confirm",
            schema=vol.Schema(
                {
                    vol.Optional(
                        CONF_USERNAME, default=entry.data.get(CONF_USERNAME, "")
                    ): selector.TextSelector(),
                    vol.Optional(CONF_ACCESS_TOKEN): _secret_selector(),
                }
            ),
            errors=errors,
            description_placeholders={"remote": entry.data[CONF_REMOTE_URL]},
        )
