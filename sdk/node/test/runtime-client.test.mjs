import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { createServer } from "node:http";
import test from "node:test";

import {
  BeeBoxInvocationError,
  BeeBoxTransportError,
  auth,
  beebox,
  field,
  hash,
  verify,
} from "../dist/index.js";
import { parseInvocationJSON } from "../dist/invocation-json.js";

function basicSignup() {
  return beebox.function(
    "signup",
    auth.signUp(),
    field.id("id").uuidv7(),
    field.integer("revision").optional(),
  );
}

function verifiedSignup() {
  return beebox.function(
    "signup",
    auth.signUp(),
    field.id("id").uuidv7(),
    field.email("email").required().unique(),
    field.password("password").required().hash(hash.argon2id()),
    verify.emailOtp({ field: "email", ttl: "10m", maxAttempts: 5 }),
  );
}

async function withHTTPServer(handler, run) {
  const server = createServer(handler);
  await new Promise((resolve, reject) => {
    server.once("error", reject);
    server.listen(0, "127.0.0.1", resolve);
  });
  const address = server.address();
  assert.ok(address && typeof address === "object");
  const url = `http://127.0.0.1:${address.port}`;
  try {
    return await run(url);
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }
}

async function readRequest(request) {
  const chunks = [];
  for await (const chunk of request) {
    chunks.push(chunk);
  }
  return Buffer.concat(chunks).toString("utf8");
}

function invocationResponse(response, body) {
  response.statusCode = 200;
  response.setHeader("Content-Type", "application/json");
  response.end(typeof body === "string" ? body : JSON.stringify(body));
}

function successSignup(identity = { id: "identity-1" }) {
  return {
    protocolVersion: "beebox.invocation/v1",
    ok: true,
    result: { identity },
  };
}

function failure(code, extra = {}) {
  return {
    protocolVersion: "beebox.invocation/v1",
    ok: false,
    error: { code, ...extra },
  };
}

function readFixture(name) {
  return readFileSync(
    new URL(`../../../specs/protocol/invocation/v1/examples/${name}`, import.meta.url),
    "utf8",
  );
}

test("Runtime client POSTs exact invoke envelope using FunctionDeclaration identity", async () => {
  let count = 0;
  let received;
  await withHTTPServer(async (request, response) => {
    count += 1;
    assert.equal(request.method, "POST");
    assert.equal(request.url, "/invocations");
    assert.equal(request.headers["content-type"], "application/json");
    assert.equal(request.headers.accept, "application/json");
    received = JSON.parse(await readRequest(request));
    invocationResponse(response, successSignup({ id: "identity-1", revision: 7 }));
  }, async (url) => {
    const signup = basicSignup();
    const runtime = beebox.runtime({ url });
    const input = { revision: 7 };
    const result = await runtime.invoke(signup, input);
    assert.deepStrictEqual(result, { identity: { id: "identity-1", revision: 7 } });
    assert.deepStrictEqual(input, { revision: 7 });
    assert.deepStrictEqual(received, {
      protocolVersion: "beebox.invocation/v1",
      operation: "invoke",
      function: signup.name,
      input: { revision: 7 },
    });
  });
  assert.equal(count, 1);
});

test("Runtime client emits current email_otp verification envelope only", async () => {
  let received;
  await withHTTPServer(async (request, response) => {
    received = JSON.parse(await readRequest(request));
    invocationResponse(response, {
      protocolVersion: "beebox.invocation/v1",
      ok: true,
      result: { challengeId: "challenge-1" },
    });
  }, async (url) => {
    const signup = verifiedSignup();
    const result = await beebox.runtime({ url }).verifyEmailOtp(signup, {
      challengeId: "challenge-1",
      candidate: "123456",
    });
    assert.deepStrictEqual(result, { challengeId: "challenge-1" });
    assert.deepStrictEqual(received, {
      protocolVersion: "beebox.invocation/v1",
      operation: "verify",
      function: signup.name,
      verification: {
        method: "email_otp",
        challengeId: "challenge-1",
        candidate: "123456",
      },
    });
    assert.equal("email" in received.verification, false);
    assert.equal("provider" in received.verification, false);
    assert.equal("identity" in received.verification, false);
  });
});

test("Runtime client emits bigint as an exact unquoted JSON integer token", async () => {
  const exact = 900719925474099312345678901234567890n;
  let wireBody = "";
  await withHTTPServer(async (request, response) => {
    wireBody = await readRequest(request);
    invocationResponse(
      response,
      `{"protocolVersion":"beebox.invocation/v1","ok":true,"result":{"identity":{"revision":${exact}}}}`,
    );
  }, async (url) => {
    const result = await beebox.runtime({ url }).invoke(basicSignup(), { revision: exact });
    assert.equal(result.identity.revision, exact);
  });
  assert.match(wireBody, new RegExp(`"revision":${exact.toString()}(?:[,}])`));
  assert.doesNotMatch(wireBody, new RegExp(`"revision":"${exact.toString()}"`));
});

test("unsafe JavaScript integer number is rejected before network transmission", async () => {
  let count = 0;
  await withHTTPServer((_request, response) => {
    count += 1;
    invocationResponse(response, successSignup());
  }, async (url) => {
    await assert.rejects(
      beebox.runtime({ url }).invoke(basicSignup(), {
        revision: Number.MAX_SAFE_INTEGER + 2,
      }),
      /use bigint for exact integer semantics/,
    );
  });
  assert.equal(count, 0);
});

test("exact response parser keeps safe integers as number, unsafe integers as bigint, and fractions fractional", () => {
  const parsed = parseInvocationJSON(
    '{"safe":42,"unsafe":900719925474099312345678901234567890,"fraction":1.5}',
  );
  assert.equal(parsed.safe, 42);
  assert.equal(typeof parsed.safe, "number");
  assert.equal(parsed.unsafe, 900719925474099312345678901234567890n);
  assert.equal(typeof parsed.unsafe, "bigint");
  assert.equal(parsed.fraction, 1.5);
  assert.equal(typeof parsed.fraction, "number");
});

test("HTTP 200 semantic identity conflict throws BeeBoxInvocationError", async () => {
  await withHTTPServer((_request, response) => {
    invocationResponse(response, failure("identity_conflict", { field: "email" }));
  }, async (url) => {
    await assert.rejects(beebox.runtime({ url }).invoke(basicSignup(), {}), (error) => {
      assert.ok(error instanceof BeeBoxInvocationError);
      assert.equal(error.code, "identity_conflict");
      assert.equal(error.field, "email");
      assert.equal(error.result, undefined);
      return true;
    });
  });
});

test("verification_dispatch_failed preserves the only allowed durable partial result", async () => {
  let count = 0;
  await withHTTPServer((_request, response) => {
    count += 1;
    invocationResponse(response, {
      protocolVersion: "beebox.invocation/v1",
      ok: false,
      error: { code: "verification_dispatch_failed", message: "safe diagnostic" },
      result: {
        identity: { id: "identity-1", status: "pending_verification" },
        verification: { challengeId: "challenge-durable" },
      },
    });
  }, async (url) => {
    await assert.rejects(beebox.runtime({ url }).invoke(verifiedSignup(), {
      email: "SECRET-EMAIL",
      password: "SECRET-PASSWORD",
    }), (error) => {
      assert.ok(error instanceof BeeBoxInvocationError);
      assert.equal(error.code, "verification_dispatch_failed");
      assert.deepStrictEqual(error.result, {
        identity: { id: "identity-1", status: "pending_verification" },
        verification: { challengeId: "challenge-durable" },
      });
      assert.equal(error.message.includes("SECRET-EMAIL"), false);
      assert.equal(error.message.includes("SECRET-PASSWORD"), false);
      return true;
    });
  });
  assert.equal(count, 1);
});

test("verification lifecycle error codes remain distinct", async () => {
  const codes = [
    "verification_invalid",
    "verification_expired",
    "verification_exhausted",
    "verification_consumed",
    "verification_challenge_not_found",
  ];
  for (const code of codes) {
    await withHTTPServer((_request, response) => {
      invocationResponse(response, failure(code));
    }, async (url) => {
      await assert.rejects(
        beebox.runtime({ url }).verifyEmailOtp(verifiedSignup(), {
          challengeId: "challenge-1",
          candidate: "SECRET-OTP",
        }),
        (error) => {
          assert.ok(error instanceof BeeBoxInvocationError);
          assert.equal(error.code, code);
          assert.equal(error.message.includes("SECRET-OTP"), false);
          return true;
        },
      );
    });
  }
});

test("invalid_request preserves safe issue metadata without rejected values", async () => {
  await withHTTPServer((_request, response) => {
    invocationResponse(response, failure("invalid_request", {
      issues: [{ field: "revision", reason: "invalid_type" }],
    }));
  }, async (url) => {
    await assert.rejects(beebox.runtime({ url }).invoke(basicSignup(), {}), (error) => {
      assert.ok(error instanceof BeeBoxInvocationError);
      assert.equal(error.code, "invalid_request");
      assert.deepStrictEqual(error.issues, [{ field: "revision", reason: "invalid_type" }]);
      return true;
    });
  });
});

test("transport HTTP 415 and 500 are not Invocation semantic errors and are not retried", async () => {
  for (const status of [415, 500]) {
    let count = 0;
    await withHTTPServer((_request, response) => {
      count += 1;
      response.statusCode = status;
      response.setHeader("Content-Type", "application/json");
      response.end('{"error":"transport-only"}');
    }, async (url) => {
      await assert.rejects(beebox.runtime({ url }).invoke(basicSignup(), {}), (error) => {
        assert.ok(error instanceof BeeBoxTransportError);
        assert.equal(error.kind, "http");
        assert.equal(error.status, status);
        assert.equal(error.outcomeUncertain, status >= 500);
        assert.equal(error instanceof BeeBoxInvocationError, false);
        return true;
      });
    });
    assert.equal(count, 1);
  }
});

test("network failure is a transport error with uncertain outcome and no retry loop", async () => {
  const server = createServer();
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  const address = server.address();
  assert.ok(address && typeof address === "object");
  const url = `http://127.0.0.1:${address.port}`;
  await new Promise((resolve) => server.close(resolve));

  await assert.rejects(beebox.runtime({ url }).invoke(basicSignup(), {}), (error) => {
    assert.ok(error instanceof BeeBoxTransportError);
    assert.equal(error.kind, "network");
    assert.equal(error.outcomeUncertain, true);
    assert.equal(error.message.includes("did not execute"), false);
    return true;
  });
});

test("AbortSignal cancellation is transport-local, uncertain after transmission, and never retried", async () => {
  let count = 0;
  let accepted;
  const acceptedPromise = new Promise((resolve) => {
    accepted = resolve;
  });
  await withHTTPServer(async (request, response) => {
    count += 1;
    await readRequest(request);
    accepted();
    await new Promise((resolve) => setTimeout(resolve, 200));
    invocationResponse(response, successSignup());
  }, async (url) => {
    const controller = new AbortController();
    const pending = beebox.runtime({ url }).invoke(basicSignup(), {}, { signal: controller.signal });
    await acceptedPromise;
    controller.abort();
    await assert.rejects(pending, (error) => {
      assert.ok(error instanceof BeeBoxTransportError);
      assert.equal(error.kind, "aborted");
      assert.equal(error.outcomeUncertain, true);
      return true;
    });
  });
  assert.equal(count, 1);
});

test("already-aborted signal fails before transmission with a known non-executed transport outcome", async () => {
  let count = 0;
  await withHTTPServer((_request, response) => {
    count += 1;
    invocationResponse(response, successSignup());
  }, async (url) => {
    const controller = new AbortController();
    controller.abort();
    await assert.rejects(
      beebox.runtime({ url }).invoke(basicSignup(), {}, { signal: controller.signal }),
      (error) => {
        assert.ok(error instanceof BeeBoxTransportError);
        assert.equal(error.kind, "aborted");
        assert.equal(error.outcomeUncertain, false);
        return true;
      },
    );
  });
  assert.equal(count, 0);
});

test("invalid HTTP 200 Runtime documents fail closed without exposing response bodies", async () => {
  const invalidBodies = [
    '{"protocolVersion":"beebox.invocation/v2","ok":true,"result":{"identity":{}}}',
    '{"protocolVersion":"beebox.invocation/v1","result":{"identity":{}}}',
    '{"protocolVersion":"beebox.invocation/v1","ok":true,"result":{"identity":{}},"error":{"code":"internal_error"}}',
    '{"protocolVersion":"beebox.invocation/v1","ok":false}',
    '{"protocolVersion":"beebox.invocation/v1","ok":false,"error":{"code":"not_a_code"}}',
    '<html>not invocation json</html>',
  ];
  for (const body of invalidBodies) {
    await withHTTPServer((_request, response) => {
      invocationResponse(response, body);
    }, async (url) => {
      await assert.rejects(beebox.runtime({ url }).invoke(basicSignup(), {}), (error) => {
        assert.ok(error instanceof BeeBoxTransportError);
        assert.equal(error.kind, "invalid_response");
        assert.equal(error.outcomeUncertain, true);
        assert.equal(error.message.includes(body), false);
        return true;
      });
    });
  }
});

test("failure result is rejected for every code except verification_dispatch_failed", async () => {
  await withHTTPServer((_request, response) => {
    invocationResponse(response, {
      protocolVersion: "beebox.invocation/v1",
      ok: false,
      error: { code: "internal_error" },
      result: { identity: { id: "must-not-be-accepted" } },
    });
  }, async (url) => {
    await assert.rejects(beebox.runtime({ url }).invoke(basicSignup(), {}), (error) => {
      assert.ok(error instanceof BeeBoxTransportError);
      assert.equal(error.kind, "invalid_response");
      return true;
    });
  });
});

test("Runtime URL validation is early, deterministic, and rejects credentials", () => {
  for (const url of [
    "not-a-url",
    "ftp://localhost:8080",
    "http://user:password@localhost:8080",
    "http://localhost:8080/#fragment",
    "http://localhost:8080/?query=yes",
    "http://localhost:8080/prefix",
  ]) {
    assert.throws(() => beebox.runtime({ url }), TypeError);
  }
  assert.doesNotThrow(() => beebox.runtime({ url: new URL("https://runtime.example/") }));
});

test("forged FunctionDeclaration is rejected before transport", async () => {
  let count = 0;
  await withHTTPServer((_request, response) => {
    count += 1;
    invocationResponse(response, successSignup());
  }, async (url) => {
    const genuine = basicSignup();
    const forged = { ...genuine };
    await assert.rejects(beebox.runtime({ url }).invoke(forged, {}), /FunctionDeclaration created by beebox\.function/);
  });
  assert.equal(count, 0);
});

test("client validation errors never include sensitive request values", async () => {
  const secret = "SECRET-PASSWORD-DO-NOT-ECHO";
  const input = {
    password: secret,
    bad: Number.MAX_SAFE_INTEGER + 2,
  };
  await assert.rejects(
    beebox.runtime({ url: "http://127.0.0.1:1" }).invoke(basicSignup(), input),
    (error) => {
      assert.equal(String(error).includes(secret), false);
      return true;
    },
  );
});

test("checked-in Invocation v1 golden responses remain consumable by Node client validation", async () => {
  const cases = [
    ["signup-no-verification.response.json", "invoke", false],
    ["signup-email-otp.response.json", "invoke", false],
    ["verify-email-otp.response.json", "verify", false],
    ["verification-invalid.response.json", "verify", true],
    ["verification-dispatch-failed.response.json", "invoke", true],
  ];

  for (const [fixture, operation, expectError] of cases) {
    await withHTTPServer((_request, response) => {
      invocationResponse(response, readFixture(fixture));
    }, async (url) => {
      const runtime = beebox.runtime({ url });
      const call = operation === "invoke"
        ? runtime.invoke(verifiedSignup(), { email: "test@example.com", password: "example-password" })
        : runtime.verifyEmailOtp(verifiedSignup(), { challengeId: "challenge", candidate: "123456" });
      if (expectError) {
        await assert.rejects(call, BeeBoxInvocationError);
      } else {
        await assert.doesNotReject(call);
      }
    });
  }
});
