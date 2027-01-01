/**
 * A browser follows its network and its page (transport.md, "Keep-alive and silent loss",
 * "Connecting again after a loss"): the device listens for the global `offline` and `online`
 * events and for `visibilitychange`.
 *
 * - With the browser context taken offline and back (`context.setOffline`), a connected page's
 *   connection is lost and back on the same `Peer`, one loss counted, with `"retrying"` then
 *   `"back"`. Whether the browser itself drops the WebSocket while offline differs between
 *   engines, and only `lost` tells which: the device's own reason, or the browser's.
 * - With the events raised in the page, which leaves its WebSocket as it was, the reason is always
 *   the device's: the WebSocket open before `offline` is counted lost at the `online` after it.
 * - A connection that waits to dial again, after a loss, dials at once at an `online`, with no
 *   `offline` before it, and when the page is shown: the test origin's proxy refuses the page's
 *   WebSockets meanwhile, and counts each attempt, which comes before any wait of the connection's
 *   would end.
 * - An `online` with no `offline` before it, and the page shown, change nothing for a connection
 *   that carries, and the device's listeners are gone once it is closed.
 *
 * The device's other WebSocket to the peer, where it collects its device mailbox, is open before
 * each test starts, so that every WebSocket the proxy refuses is the space connection's.
 */
import { expect, type Page, test } from "@playwright/test";

import { devicePage, uniqueName } from "./harness.js";

/** Why a WebSocket open before an `offline` is lost at the `online` after it. */
const networkLost = "the device's network went offline";

/** Well within the first wait after a loss, whose bound is 5 seconds and then doubles. */
const atOnce = 1_500;

/**
 * A poll that looks every 100 ms for as long as `atOnce`: the default steps grow to a second, and
 * a poll stops once its next look would come after its timeout, which leaves about half of it.
 */
const soon = { timeout: atOnce, intervals: [100] };

/** The page's window with the network events a test recorded. */
type Heard = Window & { networkEvents?: string[] };

/** How many of the page's WebSockets the proxy refused, and how many are open. */
async function sockets(
  page: Page,
): Promise<{ presenting: number; others: number; refused: number }> {
  return (await page.request.get("/test/sockets")).json();
}

/** A page with a device and a space, connected, its collecting WebSocket open too. */
async function connected(label: string, browser: import("@playwright/test").Browser) {
  const { page, errors } = await devicePage(browser);
  // The proxy finds this page's WebSockets by this cookie.
  const tag = uniqueName(label);
  await page.context().addCookies([{ name: "frasil-test-tag", value: tag, url: page.url() }]);
  await page.evaluate((name) => window.agent.create(name), uniqueName("alice"));
  const space = await page.evaluate(() => window.agent.createSpace());
  await page.evaluate(() => window.agent.connect());
  await page.evaluate((s) => window.agent.durable(s), space);
  await expect
    .poll(async () => (await sockets(page)).others, { timeout: 30_000 })
    .toBeGreaterThan(0);
  expect(await page.evaluate(() => window.agent.status())).toMatchObject({
    connected: true,
    reconnects: 0,
    losses: 0,
  });
  return { page, errors, space };
}

/** Raises `kind` where the browser raises it: on the global scope, or on the document. */
async function raise(page: Page, kind: "offline" | "online" | "visibilitychange") {
  await page.evaluate((kind) => {
    const target = kind === "visibilitychange" ? document : globalThis;
    target.dispatchEvent(new Event(kind));
  }, kind);
}

/**
 * Raises `kind` for a connection that waits to dial again, and waits until `dialed`, which must
 * come within `within` of it, long before the connection's own wait would end.
 *
 * The proxy counts a refused WebSocket before the page hears of it, so the attempt before this may
 * still be under way when `kind` is raised, and an ask that comes while an attempt is under way
 * goes with that attempt. `kind` is therefore raised again each half second until the connection
 * has waited when it came.
 */
async function dialsAtOnce(
  page: Page,
  kind: "online" | "visibilitychange",
  dialed: () => Promise<boolean>,
  within = atOnce,
) {
  const deadline = Date.now() + within;
  while (true) {
    await raise(page, kind);
    const again = Math.min(Date.now() + 500, deadline);
    do {
      if (await dialed()) return;
      await new Promise((resolve) => setTimeout(resolve, 50));
    } while (Date.now() < again);
    expect(Date.now(), `an attempt within ${within} ms of ${kind}`).toBeLessThan(deadline);
  }
}

/** Whether the proxy refused more of the page's WebSockets than `before`. */
function refusedMoreThan(page: Page, before: number): () => Promise<boolean> {
  return async () => (await sockets(page)).refused > before;
}

test("a browser taken offline and back loses its WebSocket and is back on the same Peer", async ({
  browser,
}) => {
  const { page, errors, space } = await connected("offline", browser);
  // Whether the browser raises the events for an emulated network, as the device needs.
  const heard = () => page.evaluate(() => (window as Heard).networkEvents);
  await page.evaluate(() => {
    const seen: string[] = [];
    (window as Heard).networkEvents = seen;
    for (const kind of ["offline", "online"]) {
      globalThis.addEventListener(kind, () => seen.push(kind));
    }
  });
  await page.context().setOffline(true);
  await expect.poll(heard).toEqual(["offline"]);
  await page.evaluate(() => new Promise((resolve) => setTimeout(resolve, 1_000)));
  await page.context().setOffline(false);
  await expect.poll(heard).toEqual(["offline", "online"]);

  // Long enough for a wait or two, should the browser have dropped the WebSocket while offline
  // and an attempt of the connection's have been under way at the `online`.
  await expect
    .poll(() => page.evaluate(() => window.agent.status()), { timeout: 45_000 })
    .toMatchObject({
      connected: true,
      reconnecting: false,
      losses: 1,
      reconnects: 1,
      closed: null,
    });
  const origin = new URL(page.url()).origin;
  await expect
    .poll(() => page.evaluate(() => window.agent.connections))
    .toEqual([
      { kind: "peerConnection", peer: origin, change: "retrying", lost: expect.any(String) },
      { kind: "peerConnection", peer: origin, change: "back" },
    ]);
  // The same `Peer` presents the space on its new WebSocket.
  await expect.poll(() => page.evaluate(() => window.agent.status().spaces)).toEqual([space]);
  await page.evaluate(() => window.agent.close());
  // Only the WebSockets, and the requests the browser refused while offline.
  expect(
    errors.filter(
      (error) => !/WebSocket|Failed to load resource|ERR_INTERNET_DISCONNECTED/.test(error),
    ),
  ).toEqual([]);
});

test("a WebSocket open before an offline is lost at the online after it, and dialed at once", async ({
  browser,
}) => {
  const { page, errors, space } = await connected("online", browser);
  const before = await sockets(page);

  // An `offline` alone changes nothing: the WebSocket may survive it.
  await raise(page, "offline");
  await page.evaluate(() => new Promise((resolve) => setTimeout(resolve, 1_000)));
  expect(await page.evaluate(() => window.agent.status())).toMatchObject({
    connected: true,
    losses: 0,
  });
  expect(await page.evaluate(() => window.agent.connections)).toEqual([]);

  const asked = Date.now();
  await raise(page, "online");
  await expect
    .poll(() => page.evaluate(() => window.agent.status()), { timeout: 15_000, intervals: [100] })
    .toMatchObject({
      connected: true,
      reconnecting: false,
      losses: 1,
      reconnects: 1,
      lost: null,
      closed: null,
    });
  expect(Date.now() - asked).toBeLessThan(atOnce + 1_000);
  const origin = new URL(page.url()).origin;
  await expect
    .poll(() => page.evaluate(() => window.agent.connections))
    .toEqual([
      { kind: "peerConnection", peer: origin, change: "retrying", lost: networkLost },
      { kind: "peerConnection", peer: origin, change: "back" },
    ]);
  await expect.poll(() => page.evaluate(() => window.agent.status().spaces)).toEqual([space]);
  // One WebSocket took the old one's place, once the proxy saw that one close; the collecting one
  // stayed.
  await expect.poll(() => sockets(page)).toMatchObject({ presenting: 1, others: before.others });
  await page.evaluate(() => window.agent.close());
  expect(errors.filter((error) => !/WebSocket/.test(error))).toEqual([]);
});

test("a connection waiting to dial again dials at once at the online and when the page is shown", async ({
  browser,
}) => {
  const { page, errors, space } = await connected("waiting", browser);
  expect(await (await page.request.post("/test/refuse")).json()).toEqual({ refusing: true });

  // Lost at the `online`, and dialed at once: the proxy refuses that attempt, and the connection
  // waits under a bound of 10 seconds, which doubles with each attempt after it.
  await raise(page, "offline");
  await raise(page, "online");
  await expect.poll(async () => (await sockets(page)).refused, soon).toBeGreaterThan(0);
  expect(await page.evaluate(() => window.agent.status())).toMatchObject({
    connected: false,
    reconnecting: true,
    lost: networkLost,
    losses: 1,
  });

  // Waiting: an `online` dials at once, with no `offline` before it.
  await dialsAtOnce(page, "online", refusedMoreThan(page, (await sockets(page)).refused));

  // Waiting, under a bound doubled again: the page shown dials at once.
  expect(await page.evaluate(() => document.visibilityState)).toBe("visible");
  await dialsAtOnce(page, "visibilitychange", refusedMoreThan(page, (await sockets(page)).refused));

  // Once the peer can be reached, the page shown connects the same `Peer` at once: the attempt
  // and its handshake, under a bound of 40 seconds or more.
  expect(await (await page.request.post("/test/admit")).json()).toEqual({ refusing: false });
  await dialsAtOnce(
    page,
    "visibilitychange",
    () => page.evaluate(() => window.agent.status().connected),
    2 * atOnce,
  );
  expect(await page.evaluate(() => window.agent.status())).toMatchObject({
    connected: true,
    reconnecting: false,
    losses: 1,
    reconnects: 1,
    closed: null,
  });
  await expect.poll(() => page.evaluate(() => window.agent.status().spaces)).toEqual([space]);
  const origin = new URL(page.url()).origin;
  await expect
    .poll(() => page.evaluate(() => window.agent.connections))
    .toEqual([
      { kind: "peerConnection", peer: origin, change: "retrying", lost: networkLost },
      { kind: "peerConnection", peer: origin, change: "back" },
    ]);
  await page.evaluate(() => window.agent.close());
  expect(errors.filter((error) => !/WebSocket/.test(error))).toEqual([]);
});

test("an online with no offline before it, and the page shown, change nothing that carries", async ({
  browser,
}) => {
  const { page, errors } = await connected("no-offline", browser);
  const before = await sockets(page);
  await raise(page, "online");
  await raise(page, "visibilitychange");
  await page.evaluate(() => new Promise((resolve) => setTimeout(resolve, 2_000)));
  expect(await page.evaluate(() => window.agent.status())).toMatchObject({
    connected: true,
    reconnecting: false,
    losses: 0,
    reconnects: 0,
  });
  expect(await page.evaluate(() => window.agent.connections)).toEqual([]);
  expect(await sockets(page)).toMatchObject({ presenting: before.presenting, refused: 0 });
  await page.evaluate(() => window.agent.close());
  // The device's listeners went with it: an event raised now calls nothing of a closed device,
  // which would throw.
  for (const kind of ["offline", "online", "visibilitychange"] as const) await raise(page, kind);
  expect(await page.evaluate(() => document.visibilityState)).toBe("visible");
  expect(errors).toEqual([]);
});
