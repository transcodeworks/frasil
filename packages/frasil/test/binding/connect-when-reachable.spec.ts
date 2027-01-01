/**
 * A browser that connects before its peer can be reached (`device.connectWhenReachable`): the test
 * origin's proxy drops every WebSocket of the page as it asks to upgrade, as an unreachable peer
 * does. The call resolves at once with a `Peer` that does not carry, and a `"retrying"` event with
 * no `lost` says so; the connection dials again by itself, under its waits. Once the proxy lets the
 * page's WebSockets through, the same `Peer` connects with no further call, presents the space, and
 * carries the change made before it, and a `"back"` event says so.
 */
import { expect, test } from "@playwright/test";

import { devicePage, uniqueName } from "./harness.js";

test("a browser that connects before its peer can be reached connects once it can", async ({
  browser,
}) => {
  const { page, errors } = await devicePage(browser);
  // The proxy finds this page's WebSockets by this cookie.
  const tag = uniqueName("unreachable");
  await page.context().addCookies([{ name: "frasil-test-tag", value: tag, url: page.url() }]);
  await page.evaluate((name) => window.agent.create(name), uniqueName("alice"));
  const space = await page.evaluate(() => window.agent.createSpace());
  const doc = await page.evaluate((s) => window.agent.createDocument(s), space);
  await page.evaluate(([s, d]) => window.agent.edit(s, d, 0, 0, "offline"), [space, doc] as const);

  expect(await (await page.request.post("/test/refuse")).json()).toEqual({ refusing: true });
  await page.evaluate(() => window.agent.connectWhenReachable());
  expect(await page.evaluate(() => window.agent.status())).toMatchObject({
    connected: false,
    reconnecting: true,
    closed: null,
  });
  // The first attempt goes at once, and is refused.
  await expect
    .poll(async () => (await (await page.request.get("/test/sockets")).json()).refused, {
      timeout: 30_000,
    })
    .toBeGreaterThan(0);
  expect(await page.evaluate(() => window.agent.status())).toMatchObject({
    connected: false,
    closed: null,
  });

  expect(await (await page.request.post("/test/admit")).json()).toEqual({ refusing: false });
  // A later attempt, within the waits' first bounds, connects the same `Peer`.
  await expect
    .poll(() => page.evaluate(() => window.agent.status()), { timeout: 45_000 })
    .toMatchObject({ connected: true, reconnecting: false, closed: null, spaces: [space] });
  expect(await page.evaluate(() => window.agent.status())).toMatchObject({
    reconnects: 0,
    losses: 0,
  });
  const origin = new URL(page.url()).origin;
  await expect
    .poll(() => page.evaluate(() => window.agent.connections))
    .toEqual([
      { kind: "peerConnection", peer: origin, change: "retrying", lost: null },
      { kind: "peerConnection", peer: origin, change: "back" },
    ]);

  // The change made before the connection carried reaches the peer.
  await page.evaluate((s) => window.agent.durable(s), space);
  await page.evaluate(() => window.agent.close());
  // Only the WebSockets the proxy dropped.
  expect(errors.filter((error) => !/WebSocket/.test(error))).toEqual([]);
});
