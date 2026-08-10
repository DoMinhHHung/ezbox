import assert from "node:assert/strict";
import { createServer } from "node:http";
import test from "node:test";

import { BeeBoxTransportError, auth, beebox, field } from "../dist/index.js";

function signupDeclaration() {
  return beebox.function(
    "signup",
    auth.signUp(),
    field.id("id").uuidv7(),
  );
}

async function withServer(handler, run) {
  const server = createServer(handler);
  await new Promise((resolve, reject) => {
    server.once("error", reject);
    server.listen(0, "127.0.0.1", resolve);
  });
  const address = server.address();
  assert.ok(address && typeof address === "object");
  try {
    await run(`http://127.0.0.1:${address.port}`);
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }
}

test("Runtime client does not follow HTTP redirects into a second request", async () => {
  let requests = 0;
  await withServer((request, response) => {
    requests += 1;
    response.statusCode = 307;
    response.setHeader("Location", "/redirected-invocation");
    response.end();
  }, async (url) => {
    await assert.rejects(
      beebox.runtime({ url }).invoke(signupDeclaration(), {}),
      (error) => {
        assert.ok(error instanceof BeeBoxTransportError);
        assert.equal(error.kind, "http");
        assert.equal(error.status, 307);
        return true;
      },
    );
  });
  assert.equal(requests, 1);
});

test("connection close after request acceptance is uncertain and is not retried", async () => {
  let requests = 0;
  await withServer((request) => {
    requests += 1;
    request.socket.destroy();
  }, async (url) => {
    await assert.rejects(
      beebox.runtime({ url }).invoke(signupDeclaration(), {}),
      (error) => {
        assert.ok(error instanceof BeeBoxTransportError);
        assert.equal(error.kind, "network");
        assert.equal(error.outcomeUncertain, true);
        return true;
      },
    );
  });
  assert.equal(requests, 1);
});
