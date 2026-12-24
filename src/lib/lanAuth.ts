import type { AppSettings } from "../types/bindings";

export type LanAuthValidation =
  | "ok"
  | "username_required"
  | "password_required"
  | "username_invalid"
  | "password_invalid";

type LanAuthSettings = Pick<
  AppSettings,
  "allow_lan" | "allow_lan_username" | "allow_lan_password"
>;

/** Unicode `Cc` control characters — the same set rejected by Rust `char::is_control`. */
function hasControlChar(value: string): boolean {
  for (let i = 0; i < value.length; i += 1) {
    const code = value.charCodeAt(i);
    if (code <= 0x1f || (code >= 0x7f && code <= 0x9f)) {
      return true;
    }
  }
  return false;
}

/**
 * Mirrors `validate_allow_lan_settings` in `src-tauri/src/model/settings.rs` so the Settings UI
 * blocks invalid credentials before they reach the backend (which rejects them again).
 * Usernames must not contain `:` (Mihomo `user:pass` syntax) and both values must be non-empty.
 */
export function validateLanAuthCredentials(
  username: string,
  password: string
): LanAuthValidation {
  if (hasControlChar(username)) return "username_invalid";
  if (hasControlChar(password)) return "password_invalid";
  if (username.includes(":")) return "username_invalid";
  if (!username.trim()) return "username_required";
  if (!password.trim()) return "password_required";
  return "ok";
}

/** LAN sharing may only be turned on with a complete, valid username + password pair. */
export function canEnableLanSharing(username: string, password: string): boolean {
  return validateLanAuthCredentials(username, password) === "ok";
}

/** True when LAN sharing is already ON but the stored credentials would fail validation. */
export function lanSharingNeedsAttention(
  settings: LanAuthSettings | null | undefined
): boolean {
  return (
    settings?.allow_lan === true &&
    validateLanAuthCredentials(
      settings.allow_lan_username,
      settings.allow_lan_password
    ) !== "ok"
  );
}

/**
 * Builds the atomic settings patch for a LAN sharing change. Enabling (or saving credentials
 * while enabled) returns `null` unless the credentials are valid, so `allow_lan: true` can never
 * be persisted together with missing credentials. Turning it off never sends credentials.
 */
export function buildLanSharingPatch(
  allowLan: boolean,
  username: string,
  password: string
): Partial<AppSettings> | null {
  if (!allowLan) {
    return { allow_lan: false };
  }
  if (!canEnableLanSharing(username, password)) {
    return null;
  }
  return {
    allow_lan: true,
    allow_lan_username: username,
    allow_lan_password: password,
  };
}

/** i18n key describing why the credentials are rejected (`null` when valid). */
export function lanAuthErrorKey(validation: LanAuthValidation): string | null {
  switch (validation) {
    case "username_required":
      return "settings.lanAuthUsernameRequired";
    case "password_required":
      return "settings.lanAuthPasswordRequired";
    case "username_invalid":
      return "settings.lanAuthUsernameInvalid";
    case "password_invalid":
      return "settings.lanAuthPasswordInvalid";
    default:
      return null;
  }
}
