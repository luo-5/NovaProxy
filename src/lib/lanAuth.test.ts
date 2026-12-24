import { describe, expect, it } from "vitest";
import {
  buildLanSharingPatch,
  canEnableLanSharing,
  lanAuthErrorKey,
  lanSharingNeedsAttention,
  validateLanAuthCredentials,
} from "./lanAuth";

describe("lanAuth (WP-03)", () => {
  it("rejects empty or whitespace-only username or password", () => {
    expect(validateLanAuthCredentials("", "")).toBe("username_required");
    expect(validateLanAuthCredentials("   ", "secret")).toBe("username_required");
    expect(validateLanAuthCredentials("proxyuser", "")).toBe("password_required");
    expect(validateLanAuthCredentials("proxyuser", "   ")).toBe("password_required");
    expect(validateLanAuthCredentials("proxyuser", "  \t ")).toBe("password_invalid");
    expect(canEnableLanSharing("proxyuser", "")).toBe(false);
    expect(canEnableLanSharing("", "secret")).toBe(false);
  });

  it("rejects colons in username and control characters in either field", () => {
    expect(validateLanAuthCredentials("user:name", "secret")).toBe("username_invalid");
    expect(validateLanAuthCredentials("user\nname", "secret")).toBe("username_invalid");
    expect(validateLanAuthCredentials("proxyuser", "bad\u0000pass")).toBe("password_invalid");
    expect(validateLanAuthCredentials("proxyuser", "bad\u007fpass")).toBe("password_invalid");
    // Password may contain ':' because only the username splits Mihomo `user:pass`.
    expect(validateLanAuthCredentials("proxyuser", "p@ss:word")).toBe("ok");
  });

  it("detects legacy allow_lan=true settings missing valid credentials", () => {
    expect(lanSharingNeedsAttention(null)).toBe(false);
    expect(
      lanSharingNeedsAttention({
        allow_lan: false,
        allow_lan_username: "",
        allow_lan_password: "",
      })
    ).toBe(false);
    expect(
      lanSharingNeedsAttention({
        allow_lan: true,
        allow_lan_username: "",
        allow_lan_password: "secret",
      })
    ).toBe(true);
    expect(
      lanSharingNeedsAttention({
        allow_lan: true,
        allow_lan_username: "bad:user",
        allow_lan_password: "secret",
      })
    ).toBe(true);
    expect(
      lanSharingNeedsAttention({
        allow_lan: true,
        allow_lan_username: "proxyuser",
        allow_lan_password: "strong-password",
      })
    ).toBe(false);
  });

  it("builds atomic patches and blocks enabling without valid credentials", () => {
    expect(buildLanSharingPatch(false, "", "")).toEqual({ allow_lan: false });
    expect(buildLanSharingPatch(true, "", "secret")).toBeNull();
    expect(buildLanSharingPatch(true, "proxyuser", "")).toBeNull();
    expect(buildLanSharingPatch(true, "bad:user", "secret")).toBeNull();
    expect(buildLanSharingPatch(true, "proxyuser", "strong-password")).toEqual({
      allow_lan: true,
      allow_lan_username: "proxyuser",
      allow_lan_password: "strong-password",
    });
  });

  it("maps validation codes to i18n keys", () => {
    expect(lanAuthErrorKey("ok")).toBeNull();
    expect(lanAuthErrorKey("username_required")).toBe("settings.lanAuthUsernameRequired");
    expect(lanAuthErrorKey("password_required")).toBe("settings.lanAuthPasswordRequired");
    expect(lanAuthErrorKey("username_invalid")).toBe("settings.lanAuthUsernameInvalid");
    expect(lanAuthErrorKey("password_invalid")).toBe("settings.lanAuthPasswordInvalid");
  });
});
