const REDACTED = "***REDACTED***";

// Keep this independent of IPC and React so the same filter works in a render
// failure, before the store initializes, and while IPC tracing is disabled.
const credentialField =
  /(["']?(?:\b(?:[a-z0-9_-]{0,64}(?:password|passwd|token|secret|passphrase|api[-_]?key|private[-_]?key|pre[-_]?shared[-_]?key)|secret[-_]?key|auth|auth[-_]?key|auth[-_]?str|(?:proxy-)?authorization|psk|uuid|short[-_]?id|pbk|sid|salamander|credentials?)\b|备份口令|订阅令牌|密码|私钥)["']?[ \t]*[:=：][ \t]*)((?:Bearer|Basic) \*\*\*REDACTED\*\*\*|"(?:\\.|[^"\\])*"?|'(?:\\.|[^'\\])*'?|[^\r\n&,;}]+)/gi;

export function redactSensitiveText(raw: unknown): string {
  // Structured rejection payloads can include command arguments. Never serialize them.
  if (raw != null && typeof raw === "object" && !(raw instanceof Error)) return REDACTED;
  const str = raw instanceof Error ? `${raw.name}: ${raw.message}` : String(raw);
  return str
    .replace(
      /-----BEGIN [^-]*PRIVATE KEY-----[\s\S]*?(?:-----END [^-]*PRIVATE KEY-----|$)/gi,
      "-----BEGIN PRIVATE KEY-----\n***REDACTED***\n-----END PRIVATE KEY-----"
    )
    // Subscription credentials can be in the path, fragment or authority as
    // well as the query. Share links may encode the entire record as one token.
    .replace(/\b([a-z][a-z0-9+.-]*:\/\/)[^\s"<>]+/gi, "$1***REDACTED***")
    .replace(/\b(Bearer|Basic)[ \t]+[^\s"',;]+/gi, "$1 ***REDACTED***")
    .replace(credentialField, (_match, prefix: string, value: string) => {
      if (/^(?:Bearer|Basic) \*\*\*REDACTED\*\*\*$/i.test(value)) return prefix + value;
      const quote = value.startsWith('"') || value.startsWith("'") ? value[0] : "";
      return prefix + quote + REDACTED + quote;
    })
    .replace(
      /("id"\s*:\s*")([^"\r\n]{8,})(")/gi,
      (_match, prefix: string, value: string, suffix: string) =>
        prefix + (/^\d+$/.test(value) ? value : REDACTED) + suffix
    )
    .replace(/\b(?:[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}|[0-9a-f]{32})\b/gi, "***UUID***");
}

export function sanitizeFrontendDiagnosticText(raw: unknown): string {
  // Redact before bounding the diagnostic so partial credentials never survive.
  const text = redactSensitiveText(raw);
  if (text.length <= 400) return text;
  const last = text.charCodeAt(399);
  return text.slice(0, last >= 0xd800 && last <= 0xdbff ? 399 : 400);
}
