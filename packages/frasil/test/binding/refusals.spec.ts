/**
 * A peer that answers and refuses: the test origin's proxy closes the page's space connection with
 * the code of a refusal, `credential_refused`, where it would close with `reconnect`, and the
 * connection ends with that code in its status. A handshake the proxy answers with an HTTP status
 * fails to open as a dropped one does: a page learns no status of a WebSocket that failed to open,
 * so `connect` fails with `connection`, not `peer_refused`.
 */
import { expect, test } from "@playwright/test";

import { devicePage, uniqueName } from "./harness.js";

/** The close code of `credential_refused`: 4000 plus its number. */
const CREDENTIAL_REFUSED = 4013;

test("a connection the peer closes with a refusal ends with its code", async ({ browser }) => {
  const { page, errors } = await devicePage(browser);
  // The proxy finds this page's WebSockets by this cookie.
  const tag = uniqueName("refused-close");
  await page.context().addCookies([{ name: "frasil-test-tag", value: tag, url: page.url() }]);
  await page.evaluate((name) => window.agent.create(name), uniqueName("alice"));
  const space = await page.evaluate(() => window.agent.createSpace());
  await page.evaluate(() => window.agent.connect());
  await page.evaluate((s) => window.agent.durable(s), space);

  const asked = await page.request.post(`/test/reconnect?code=${CREDENTIAL_REFUSED}`);
  expect((await asked.json()).closed).toBeGreaterThan(0);
  await expect
    .poll(() => page.evaluate(() => window.agent.status()), { timeout: 30_000 })
    .toMatchObject({
      connected: false,
      reconnecting: false,
      closed: "closed by the peer: credential_refused",
      closedCode: "credential_refused",
    });
  await page.evaluate(() => window.agent.close());
  expect(errors).toEqual([]);
});

test("a handshake the peer answers with a client error fails as a connection", async ({
  browser,
}) => {
  const { page } = await devicePage(browser);
  const tag = uniqueName("refused-handshake");
  await page.context().addCookies([{ name: "frasil-test-tag", value: tag, url: page.url() }]);
  await page.evaluate((name) => window.agent.create(name), uniqueName("alice"));
  await page.evaluate(() => window.agent.createSpace());

  expect(await (await page.request.post("/test/refuse?status=401")).json()).toEqual({
    refusing: true,
  });
  const failed = await page.evaluate(async () => {
    try {
      await window.agent.connect();
      return null;
    } catch (error) {
      const { code, status, peerCode } = error as {
        code?: string;
        status?: number;
        peerCode?: string;
      };
      return { code, status: status ?? null, peerCode: peerCode ?? null };
    }
  });
  expect(failed).toEqual({ code: "connection", status: null, peerCode: null });
  expect((await (await page.request.get("/test/sockets")).json()).refused).toBeGreaterThan(0);
  expect(await (await page.request.post("/test/admit")).json()).toEqual({ refusing: false });
  await page.evaluate(() => window.agent.close());
});
