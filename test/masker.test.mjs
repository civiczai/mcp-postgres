import test from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { createMasker, maskData, maskJsonRpcLine, scrubInlineSecrets } from "../src/masker.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const cliPath = path.resolve(__dirname, "../src/cli.mjs");

test("hard-redacts secrets and keeps empty strings/nulls", () => {
  const input = {
    password: "my-secret-password",
    passwordHash: "$2a$10$abcdef",
    token_c: "ocpi-secret-token-c",
    clientSecret: "super-secret",
    apiKey: "sk-1234567890",
    authorization: "Token abcdef1234567890",
    emptySecret: "",
    nullSecret: null,
  };
  const out = maskData(input, createMasker({}));
  assert.equal(out.password, "[REDACTED]");
  assert.equal(out.passwordHash, "[REDACTED]");
  assert.equal(out.token_c, "[REDACTED]");
  assert.equal(out.clientSecret, "[REDACTED]");
  assert.equal(out.apiKey, "[REDACTED]");
  assert.equal(out.authorization, "[REDACTED]");
  assert.equal(out.emptySecret, "");
  assert.equal(out.nullSecret, null);
});

test("partially masks emails, phones, and driver/PII identifiers", () => {
  const input = {
    email: "alice.tan@example.com",
    driverEmail: "bo@sub.domain.co",
    phone: "+60123456789",
    mobileNumber: "12345",
    idTag: "RFID99887766",
    rfid: "AB12",
    plateNumber: "WXY1234",
    fullName: "Alice Tan",
    nric: "900101-14-5678",
  };
  const out = maskData(input, createMasker({}));
  assert.equal(out.email, "al***@ex***.com");
  assert.equal(out.driverEmail, "b***@su***.co");
  assert.equal(out.phone, "+60***89");
  assert.equal(out.mobileNumber, "***");
  assert.equal(out.idTag, "RF***66");
  assert.equal(out.rfid, "***");
  assert.equal(out.plateNumber, "WX***34");
  assert.equal(out.fullName, "Al***an");
  assert.equal(out.nric, "90***78");
});

test("preserves OCPP/OCPI operational fields untouched", () => {
  const input = {
    id: "550e8400-e29b-41d4-a716-446655440000",
    evse_uid: "MY-EVSE-01",
    location_id: "LOC-100",
    connector_id: 1,
    chargePointSid: "CP-SG-001",
    transaction_id: 42,
    session_id: "sess-123",
    cdr_id: "cdr-456",
    party_id: "ABC",
    country_code: "MY",
    status: "AVAILABLE",
    ocpi_status_code: 2001,
    error_code: "InternalError",
    reason: "PowerUp",
    last_updated: "2026-12-21T00:00:00Z",
    created_at: "2026-12-20T00:00:00Z",
    model: "SingleSocketCharger",
    vendor_name: "VendorX",
  };
  const out = maskData(input, createMasker({}));
  assert.deepEqual(out, input);
});

test("recursively masks nested JSON objects and JSON-encoded string columns", () => {
  const input = {
    id: "row-1",
    payload: JSON.stringify({
      status: "CHARGING",
      auth_id: "TAG12345678",
      contact: { email: "driver@ev.my", phone: "+60198765432" },
    }),
    request: JSON.stringify({
      evse_uid: "EVSE-99",
      status: "BLOCKED",
    }),
  };
  const out = maskData(input, createMasker({}));
  const parsedPayload = JSON.parse(out.payload);
  assert.equal(parsedPayload.status, "CHARGING");
  assert.equal(parsedPayload.auth_id, "TA***78");
  assert.equal(parsedPayload.contact.email, "dr***@e***.my");
  assert.equal(parsedPayload.contact.phone, "+60***32");
  // Untouched JSON string retains exact formatting
  assert.equal(out.request, input.request);
});

test("scrubs inline credentials inside free-text strings", () => {
  assert.equal(
    scrubInlineSecrets("HTTP 401 Authorization: Token abcdef1234567890 rejected"),
    "HTTP 401 Authorization: Token [REDACTED] rejected"
  );
  assert.equal(
    scrubInlineSecrets("Failed using Bearer eyJhbGciOiJIUzI1NiJ9.abcdef12345"),
    "Failed using Bearer [REDACTED]"
  );
  assert.equal(
    scrubInlineSecrets("connect failed postgresql://dbuser:SuperPass99@db.local:5432/app"),
    "connect failed postgresql://dbuser:[REDACTED]@db.local:5432/app"
  );
  assert.equal(
    scrubInlineSecrets("Token abcdef1234567890xyz expired"),
    "Token [REDACTED] expired"
  );
});

test("honors PII_MASK_ENABLED, PII_MASK_ALLOW_KEYS, and EXTRA key envs", () => {
  const input = {
    email: "alice.tan@example.com",
    customSecret: "topsecret",
    customPii: "9876543210",
  };
  const disabled = maskData(input, createMasker({ PII_MASK_ENABLED: "false" }));
  assert.deepEqual(disabled, input);

  const custom = maskData(
    input,
    createMasker({
      PII_MASK_ALLOW_KEYS: "email",
      PII_MASK_EXTRA_SECRET_KEYS: "custom_secret",
      PII_MASK_EXTRA_PII_KEYS: "customPii",
    })
  );
  assert.equal(custom.email, "alice.tan@example.com");
  assert.equal(custom.customSecret, "[REDACTED]");
  assert.equal(custom.customPii, "98***10");
});

test("maskJsonRpcLine handles tool text payloads cleanly and preserves non-JSON lines", () => {
  const rpc = JSON.stringify({
    jsonrpc: "2.0",
    id: 1,
    result: {
      content: [
        {
          type: "text",
          text: JSON.stringify(
            [
              {
                email: "alice.tan@example.com",
                phone: "+60123456789",
                token_c: "supersecret123",
                evse_uid: "MY-EVSE-01",
                status: "AVAILABLE",
              },
            ],
            null,
            2
          ),
        },
      ],
    },
  });
  const maskedLine = maskJsonRpcLine(rpc, createMasker({}));
  const parsed = JSON.parse(maskedLine);
  const rows = JSON.parse(parsed.result.content[0].text);
  assert.deepEqual(rows, [
    {
      email: "al***@ex***.com",
      phone: "+60***89",
      token_c: "[REDACTED]",
      evse_uid: "MY-EVSE-01",
      status: "AVAILABLE",
    },
  ]);

  assert.equal(maskJsonRpcLine("not-json", createMasker({})), "not-json");
});

test("cli.mjs masks JSON-RPC stdio lines end-to-end", () => {
  const tmpFile = path.join(os.tmpdir(), `mcp-pg-mock-${process.pid}-${Date.now()}.mjs`);
  fs.writeFileSync(
    tmpFile,
    `
process.stdout.write(JSON.stringify({
  jsonrpc: "2.0",
  id: 7,
  result: {
    content: [{
      type: "text",
      text: JSON.stringify([{ email: "bob@example.com", token_c: "xyz999", evse_uid: "E-1" }])
    }]
  }
}) + "\\n");
`,
    "utf8"
  );
  try {
    const res = spawnSync(process.execPath, [cliPath, tmpFile], {
      env: { ...process.env, MCP_POSTGRES_RAW_BIN: process.execPath, PII_MASK_ENABLED: "true" },
      encoding: "utf8",
    });
    assert.equal(res.status, 0, res.stderr);
    const outObj = JSON.parse(res.stdout.trim());
    const rows = JSON.parse(outObj.result.content[0].text);
    assert.equal(rows[0].email, "bo***@ex***.com");
    assert.equal(rows[0].token_c, "[REDACTED]");
    assert.equal(rows[0].evse_uid, "E-1");
  } finally {
    if (fs.existsSync(tmpFile)) fs.unlinkSync(tmpFile);
  }
});
