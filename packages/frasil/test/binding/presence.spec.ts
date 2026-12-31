/**
 * Live channels and presence (ext-ephemeral.md) between browsers, each page its own device in a
 * browser context of its own, through the test peer, which relays the channel (its `ephemeral`
 * extension is on, as `peer.mjs` starts it). No page has another path to another: a browser
 * reaches the others through a peer only.
 *
 * - Two devices enter and list each other with their values; a new value reaches the other;
 *   `leave` takes a device off the other's list at once; a page that closes goes off it by the
 *   peer's notice, long before the 75 seconds of silence; `me()` is the entry the other lists.
 * - Presence narrowed to a document is apart from the space's.
 * - Messages reach every device connected; `sendTo` reaches its target only, of three.
 * - A value set 100 times ends on the last one at the other; a parser's refusal is counted.
 *
 * The long scenario at the end keeps one page hidden for six minutes, so that the browser slows
 * its timers, and records whether the other page lists it throughout, how often its keep-alive
 * arrived, and how a chain of one-second timers in the hidden page ran. It takes seven minutes, so
 * it runs only with `FRASIL_TEST_HIDDEN_TAB=1`, in Chromium. Playwright keeps every page it drives
 * shown, so the hidden page is in a Chrome the scenario starts itself and drives over the DevTools
 * protocol, headless (`FRASIL_TEST_HIDDEN_HEADED=1` for a window), hidden behind a second tab of
 * its window. That Chrome is `FRASIL_TEST_CHROME`, else the project's `executablePath`, else
 * Playwright's Chromium; Chrome's headless shell never hides a page.
 */
import { spawn } from "node:child_process";
import { existsSync, mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { type Browser, expect, type Page, test } from "@playwright/test";

import { devicePage, uniqueName } from "./harness.js";

const extensions = process.env.FRASIL_EXTENSIONS;
const relays = extensions === undefined || /(^|[\s,])(ext-)?ephemeral([\s,]|$)/.test(extensions);
test.skip(
  !relays,
  "the test peer relays no live channel: its FRASIL_EXTENSIONS leaves ephemeral out",
);

interface Devices {
  pages: { page: Page; errors: string[] }[];
  ids: string[];
  space: string;
  doc: string;
}

/**
 * `count` devices, each in a page of its own: the first makes a space with a document and grants
 * the others, which take the space's events from it, and each connects to the test peer, which
 * then holds the space for it.
 */
async function devicesInOneSpace(browser: Browser, count: number): Promise<Devices> {
  const pages = [];
  for (let index = 0; index < count; index += 1) pages.push(await devicePage(browser));
  const [first, ...rest] = pages as [Devices["pages"][number], ...Devices["pages"]];
  const ids = [];
  const others = [];
  for (const other of rest) {
    others.push(await other.page.evaluate((n) => window.agent.create(n), uniqueName("live")));
  }
  ids.push((await first.page.evaluate((n) => window.agent.create(n), uniqueName("live"))).id);
  const space = await first.page.evaluate(() => window.agent.createSpace());
  for (const other of others) {
    ids.push(other.id);
    await first.page.evaluate(([s, id, keys]) => window.agent.grant(s, id, keys), [
      space,
      other.id,
      other.keys,
    ] as const);
  }
  const doc = await first.page.evaluate((s) => window.agent.createDocument(s), space);
  await first.page.evaluate(() => window.agent.connect());
  await first.page.evaluate((s) => window.agent.durable(s), space);
  const events = await first.page.evaluate((s) => window.agent.signedEvents(s), space);
  for (const other of rest) {
    await other.page.evaluate((s) => window.agent.follow(s), space);
    const ingested = await other.page.evaluate(([s, e]) => window.agent.ingest(s, e), [
      space,
      events,
    ] as const);
    expect(ingested.refused).toEqual([]);
    await other.page.evaluate(() => window.agent.connect());
  }
  for (const { page } of pages) await waitHeld(page, space);
  return { pages, ids, space, doc };
}

/** Waits until the page's peer connection holds the space. */
async function waitHeld(page: Page, space: string): Promise<void> {
  await expect
    .poll(() => page.evaluate((s) => window.agent.status().spaces.includes(s), space), {
      timeout: 30_000,
    })
    .toBe(true);
}

test("two browsers enter, list each other, follow a new value, and see a leave and a close at once", async ({
  browser,
}) => {
  const {
    pages: [alice, bob],
    ids: [aliceId, bobId],
    space,
    doc,
  } = (await devicesInOneSpace(browser, 2)) as Devices & {
    pages: [Devices["pages"][number], Devices["pages"][number]];
    ids: [string, string];
  };
  for (const { page } of [alice, bob]) {
    await page.evaluate((s) => window.agent.openPresence("here", s), space);
    await page.evaluate(([s, d]) => window.agent.openPresence("note", s, d), [space, doc] as const);
  }
  await bob.page.evaluate(() => window.agent.watchLive("here"));

  await alice.page.evaluate(() => window.agent.enter("here", { name: "Ada" }));
  await bob.page.evaluate(() => window.agent.enter("here", { name: "Bob" }));
  // Each list comes with the frame `enter` sent, through the peer: within 5 seconds, far under
  // the 15 after which a keep-alive would bring it. The waits of 5,000 below say the same.
  const { list: bobSees } = await bob.page.evaluate(() =>
    window.agent.waitList("here", [{ name: "Ada" }], 5_000),
  );
  const { list: aliceSees } = await alice.page.evaluate(() =>
    window.agent.waitList("here", [{ name: "Bob" }], 5_000),
  );
  expect(bobSees).toEqual([
    {
      from: { device: aliceId, level: "administer" },
      data: { name: "Ada" },
      age: expect.any(Number),
    },
  ]);
  expect(aliceSees).toEqual([
    { from: { device: bobId, level: "write" }, data: { name: "Bob" }, age: expect.any(Number) },
  ]);
  // `me()` is the entry the other device lists for this one, with an age of 0.
  const aliceMe = await alice.page.evaluate(() => window.agent.me("here"));
  expect(aliceMe).toEqual({ ...bobSees[0], age: 0 });
  const bobMe = await bob.page.evaluate(() => window.agent.me("here"));
  expect(bobMe).toEqual({ ...aliceSees[0], age: 0 });

  // A new value reaches the other, in its list and in its store.
  await alice.page.evaluate(() => window.agent.enter("here", { name: "Ada Lovelace" }));
  await bob.page.evaluate(() => window.agent.waitList("here", [{ name: "Ada Lovelace" }], 5_000));
  await expect
    .poll(() => bob.page.evaluate(() => window.agent.heardBy("here").at(-1)))
    .toEqual([{ name: "Ada Lovelace" }]);

  // Presence narrowed to the document is apart from the space's: Alice enters the note's, from
  // the document's handle, and Bob, through the space's presence narrowed to it, lists her there
  // and still only her space value in the space.
  await alice.page.evaluate(() => window.agent.enter("note", { name: "Ada, in the note" }));
  await bob.page.evaluate(() => window.agent.waitList("note", [{ name: "Ada, in the note" }]));
  expect(
    (await bob.page.evaluate(() => window.agent.list("here"))).map((entry) => entry.data),
  ).toEqual([{ name: "Ada Lovelace" }]);
  await alice.page.evaluate(() => window.agent.leavePresence("note"));
  await bob.page.evaluate(() => window.agent.waitList("note", [], 5_000));
  expect(
    (await bob.page.evaluate(() => window.agent.list("here"))).map((entry) => entry.data),
  ).toEqual([{ name: "Ada Lovelace" }]);

  // A leave takes Alice off Bob's list at once, and entering again puts her back.
  await alice.page.evaluate(() => window.agent.leavePresence("here"));
  const left = await bob.page.evaluate(() => window.agent.waitList("here", [], 5_000));
  expect(left.elapsed).toBeLessThan(5_000);
  expect(await alice.page.evaluate(() => window.agent.me("here"))).toBeUndefined();
  await alice.page.evaluate(() => window.agent.enter("here", { name: "Ada" }));
  await bob.page.evaluate(() => window.agent.waitList("here", [{ name: "Ada" }], 5_000));

  // Entering lasts across a lost connection: Bob goes offline, which empties his list and takes
  // him off Alice's. Once he connects again Alice lists him at once, with no call of presence,
  // and he lists her when her value is next sent, at her keep-alive.
  await bob.page.evaluate(() => window.agent.disconnect());
  await bob.page.evaluate(() => window.agent.waitList("here", [], 5_000));
  await alice.page.evaluate(() => window.agent.waitList("here", [], 5_000));
  await bob.page.evaluate(() => window.agent.connect());
  await alice.page.evaluate(() => window.agent.waitList("here", [{ name: "Bob" }], 5_000));
  await bob.page.evaluate(() => window.agent.waitList("here", [{ name: "Ada" }]));

  // Alice's page closes without a leave: her socket closes, the peer tells Bob she is gone, and
  // Bob drops her at once: sooner than the 17 seconds a value lingers while another path may
  // carry its sender, which a browser has none of, and than the 75 seconds of silence.
  await alice.page.context().close();
  const closed = await bob.page.evaluate(() => window.agent.waitList("here", [], 10_000));
  expect(closed.elapsed).toBeLessThan(10_000);
  expect(alice.errors).toEqual([]);
  expect(bob.errors).toEqual([]);
});

test("a device that connects later lists who is here, from what the peer holds", async ({
  browser,
}) => {
  const { pages, ids, space } = await devicesInOneSpace(browser, 3);
  const [alice, bob, carol] = pages as [
    Devices["pages"][number],
    Devices["pages"][number],
    Devices["pages"][number],
  ];
  for (const { page } of pages) {
    await page.evaluate((s) => window.agent.openPresence("here", s), space);
  }
  // Carol is offline while the others enter, so no frame of theirs reaches her.
  await carol.page.evaluate(() => window.agent.disconnect());
  await alice.page.evaluate(() => window.agent.enter("here", { name: "Ada" }));
  await bob.page.evaluate(() => window.agent.enter("here", { name: "Bob" }));
  await alice.page.evaluate(() => window.agent.waitList("here", [{ name: "Bob" }], 5_000));
  // Once she connects she lists both within 5 seconds, in device ID order: from the values the
  // peer holds, since the others send theirs again only every 15 seconds.
  const expected = [
    { id: ids[0] as string, name: "Ada" },
    { id: ids[1] as string, name: "Bob" },
  ]
    .sort((a, b) => (a.id < b.id ? -1 : 1))
    .map(({ name }) => ({ name }));
  await carol.page.evaluate(() => window.agent.connect());
  await carol.page.evaluate((e) => window.agent.waitList("here", e, 5_000), expected);
  for (const { errors } of pages) expect(errors).toEqual([]);
});

test("messages reach every device connected, and sendTo its target only", async ({ browser }) => {
  const { pages, ids, space } = await devicesInOneSpace(browser, 3);
  const [alice, bob, carol] = pages as [
    Devices["pages"][number],
    Devices["pages"][number],
    Devices["pages"][number],
  ];
  const [, bobId] = ids as [string, string, string];
  for (const { page } of pages) {
    await page.evaluate((s) => window.agent.openChannel("ping", s, "ping"), space);
  }

  await alice.page.evaluate((to) => window.agent.sendTo("ping", [to], { text: "to Bob" }), bobId);
  await alice.page.evaluate(() => window.agent.send("ping", { text: "to everyone" }));
  const texts = (page: Page) =>
    page.evaluate(() =>
      (window.agent.heardBy("ping") as { data: { text: string } }[]).map((m) => m.data.text),
    );
  await expect.poll(() => texts(bob.page)).toEqual(["to Bob", "to everyone"]);
  await expect.poll(() => texts(carol.page)).toEqual(["to everyone"]);
  // Carol heard the message sent after the targeted one, and still not the targeted one; Alice
  // hears none of her own.
  await carol.page.waitForTimeout(1_000);
  expect(await texts(carol.page)).toEqual(["to everyone"]);
  expect(await texts(alice.page)).toEqual([]);
  const [message] = (await bob.page.evaluate(() => window.agent.heardBy("ping"))) as {
    from: unknown;
  }[];
  expect(message?.from).toEqual({ device: ids[0], level: "administer" });
  for (const { errors } of pages) expect(errors).toEqual([]);
});

test("a value set 100 times ends on the last, and a parser's refusal is counted", async ({
  browser,
}) => {
  const {
    pages: [alice, bob],
    space,
  } = (await devicesInOneSpace(browser, 2)) as Devices & {
    pages: [Devices["pages"][number], Devices["pages"][number]];
  };
  await alice.page.evaluate((s) => window.agent.openChannel("cursor", s, "cursor"), space);
  await bob.page.evaluate((s) => window.agent.openChannel("cursor", s, "cursor"), space);
  await bob.page.evaluate(() => window.agent.watchLive("cursor"));
  // As a pointer moves: no call waits for the one before. At most 30 frames a second leave, the
  // latest value winning.
  await alice.page.evaluate(async () => {
    const moves = [];
    for (let x = 1; x <= 100; x += 1) moves.push(window.agent.setLive("cursor", { x, y: 2 * x }));
    await Promise.all(moves);
  });
  await bob.page.evaluate(() => window.agent.waitList("cursor", [{ x: 100, y: 200 }]));
  await expect
    .poll(() => bob.page.evaluate(() => window.agent.heardBy("cursor").at(-1)))
    .toEqual([{ x: 100, y: 200 }]);

  // A presence value its parser refuses is skipped and counted once, however often it is read.
  await bob.page.evaluate((s) => window.agent.openPresence("strict", s, undefined, true), space);
  await alice.page.evaluate((s) => window.agent.openPresence("strict", s), space);
  await alice.page.evaluate(() => window.agent.enter("strict", { nickname: "no name" }));
  await expect
    .poll(() =>
      bob.page.evaluate(() =>
        window.agent.list("strict").then(() => window.agent.invalidCount("strict")),
      ),
    )
    .toBe(1);
  expect(await bob.page.evaluate(() => window.agent.list("strict"))).toEqual([]);
  expect(await bob.page.evaluate(() => window.agent.invalidCount("strict"))).toBe(1);
  await alice.page.evaluate(() => window.agent.enter("strict", { name: "Ada" }));
  await bob.page.evaluate(() => window.agent.waitList("strict", [{ name: "Ada" }]));
  expect(alice.errors).toEqual([]);
  expect(bob.errors).toEqual([]);
});

/** A tab of {@link plainChrome}: evaluates an expression, awaiting what it returns. */
interface PlainTab {
  targetId: string;
  evaluate<T>(expression: string): Promise<T>;
}

/**
 * Chrome started by the test with nothing of Playwright in it, driven over the DevTools protocol
 * alone. Playwright turns on focus emulation in every page it drives, which keeps the page shown,
 * so that a page it drives never becomes hidden, in a window or not.
 */
async function plainChrome(executable: string) {
  const profile = mkdtempSync(join(tmpdir(), "frasil-hidden-"));
  const headless = process.env.FRASIL_TEST_HIDDEN_HEADED ? [] : ["--headless=new"];
  const child = spawn(
    executable,
    [
      `--user-data-dir=${profile}`,
      "--remote-debugging-port=0",
      "--no-first-run",
      "--no-default-browser-check",
      ...headless,
      "about:blank",
    ],
    { stdio: "ignore" },
  );
  // Chrome ends with the test's process, however the test ends, and its profile goes with it.
  const exited = new Promise((resolve) => child.once("exit", resolve));
  const end = (): void => {
    child.kill("SIGKILL");
    rmSync(profile, { recursive: true, force: true, maxRetries: 5 });
  };
  process.once("exit", end);
  const stop = async (): Promise<void> => {
    process.off("exit", end);
    child.kill();
    const forced = setTimeout(() => child.kill("SIGKILL"), 5_000);
    await exited;
    clearTimeout(forced);
    rmSync(profile, { recursive: true, force: true, maxRetries: 5 });
  };
  let socket: WebSocket;
  try {
    const portFile = join(profile, "DevToolsActivePort");
    const started = Date.now();
    while (!existsSync(portFile) || !readFileSync(portFile, "utf8").includes("\n")) {
      if (Date.now() - started > 30_000) throw new Error("Chrome did not start");
      await new Promise((resolve) => setTimeout(resolve, 100));
    }
    const [port, path] = readFileSync(portFile, "utf8").split("\n");
    socket = new WebSocket(`ws://127.0.0.1:${port}${path}`);
    await new Promise((resolve, reject) => {
      socket.onopen = resolve;
      socket.onerror = () => reject(new Error("Chrome's DevTools socket did not open"));
    });
  } catch (error) {
    await stop();
    throw error;
  }
  let last = 0;
  const waiting = new Map<number, { resolve(value: unknown): void; reject(error: Error): void }>();
  socket.onmessage = (event) => {
    const message = JSON.parse(String(event.data));
    const call = waiting.get(message.id);
    if (call === undefined) return;
    waiting.delete(message.id);
    if (message.error) call.reject(new Error(message.error.message));
    else call.resolve(message.result);
  };
  // biome-ignore lint/suspicious/noExplicitAny: the protocol's results, read by name
  const send = (method: string, params: object = {}, sessionId?: string): Promise<any> =>
    new Promise((resolve, reject) => {
      last += 1;
      waiting.set(last, { resolve, reject });
      socket.send(JSON.stringify({ id: last, method, params, sessionId }));
    });
  return {
    send,
    async tab(url: string): Promise<PlainTab> {
      const { targetId } = await send("Target.createTarget", { url });
      const { sessionId } = await send("Target.attachToTarget", { targetId, flatten: true });
      return {
        targetId,
        async evaluate<T>(expression: string): Promise<T> {
          const result = await send(
            "Runtime.evaluate",
            { expression, awaitPromise: true, returnByValue: true },
            sessionId,
          );
          if (result.exceptionDetails) {
            const details = result.exceptionDetails;
            throw new Error(details.exception?.description ?? details.text);
          }
          return result.result.value as T;
        },
      };
    },
    async close(): Promise<void> {
      socket.close();
      await stop();
    },
  };
}

/** What the hidden-tab scenario saw, for its report. */
interface HiddenReport {
  how: string;
  states: [number, string][];
  gaps: { max: number; afterFiveMinutes: number[]; byMinute: { ticks: number; max: number }[] };
  samples: number;
  missing: number[];
  heard: number[];
  intervals: number[];
}

test("a page hidden for six minutes stays in the other's list", async ({
  browser,
  playwright,
  launchOptions,
  baseURL,
}, testInfo) => {
  test.skip(!process.env.FRASIL_TEST_HIDDEN_TAB, "seven minutes long: FRASIL_TEST_HIDDEN_TAB=1");
  test.skip(testInfo.project.name !== "chromium", "measured in Chromium");
  test.setTimeout(12 * 60_000);
  const hiddenFor = Number(process.env.FRASIL_TEST_HIDDEN_SECONDS ?? 360) * 1000;
  // Chrome itself, not its headless shell, with none of the switches with which Playwright turns
  // off the throttling of background pages: it throttles as a browser a person uses does.
  const chrome = await plainChrome(
    process.env.FRASIL_TEST_CHROME ??
      launchOptions.executablePath ??
      playwright.chromium.executablePath(),
  );
  try {
    const watcher = await devicePage(browser);
    const hidden = await chrome.tab(`${baseURL}/runner.html`);
    const started = Date.now();
    while (!(await hidden.evaluate<boolean>("window.ready !== undefined"))) {
      if (Date.now() - started > 30_000) throw new Error("the package did not load");
      await new Promise((resolve) => setTimeout(resolve, 100));
    }
    await hidden.evaluate("window.ready");

    // The watcher makes a space and grants the hidden device, which takes its events and connects.
    const keys = await hidden.evaluate<{ id: string; keys: string }>(
      `window.agent.create(${JSON.stringify(uniqueName("hidden"))})`,
    );
    await watcher.page.evaluate((n) => window.agent.create(n), uniqueName("watcher"));
    const space = await watcher.page.evaluate(() => window.agent.createSpace());
    await watcher.page.evaluate(([s, id, k]) => window.agent.grant(s, id, k), [
      space,
      keys.id,
      keys.keys,
    ] as const);
    await watcher.page.evaluate(() => window.agent.connect());
    await watcher.page.evaluate((s) => window.agent.durable(s), space);
    const events = await watcher.page.evaluate((s) => window.agent.signedEvents(s), space);
    const s = JSON.stringify(space);
    await hidden.evaluate(`window.agent.follow(${s})`);
    await hidden.evaluate(`window.agent.ingest(${s}, ${JSON.stringify(events)})`);
    await hidden.evaluate("window.agent.connect()");
    await waitHeld(watcher.page, space);
    await hidden.evaluate(
      `window.helpers.until(() => window.agent.status().spaces.includes(${s}), "the space")`,
    );
    await hidden.evaluate(`window.agent.openPresence("here", ${s})`);
    await watcher.page.evaluate((sp) => window.agent.openPresence("here", sp), space);
    await hidden.evaluate(`window.agent.enter("here", { name: "hidden" })`);
    await watcher.page.evaluate(() => window.agent.waitList("here", [{ name: "hidden" }]));

    // The hidden page records its visibility and a chain of one-second timers, as the device's
    // keep-alive is a chain of timers.
    await hidden.evaluate(`(() => {
      window.ticks = [];
      window.states = [[performance.now(), document.visibilityState]];
      document.addEventListener("visibilitychange", () =>
        window.states.push([performance.now(), document.visibilityState]));
      const tick = () => {
        window.ticks.push(performance.now());
        setTimeout(tick, 1000);
      };
      tick();
    })()`);

    // Hidden as a person hides a tab: another tab of its window brought to the front; if it is
    // still shown, its window minimised.
    let how = "another tab of its window opened in front of it";
    await chrome.tab("about:blank");
    const visibility = () => hidden.evaluate<string>("document.visibilityState");
    if ((await visibility()) !== "hidden") {
      how = "its window minimised";
      const { windowId } = await chrome.send("Browser.getWindowForTarget", {
        targetId: hidden.targetId,
      });
      await chrome.send("Browser.setWindowBounds", {
        windowId,
        bounds: { windowState: "minimized" },
      });
    }
    await expect.poll(visibility, { timeout: 5_000 }).toBe("hidden");

    // The watcher reads its list every second while the other page is hidden.
    const seen = await watcher.page.evaluate(async (duration) => {
      const began = Date.now();
      const samples: { at: number; age: number | undefined }[] = [];
      while (Date.now() - began < duration) {
        const list = await window.agent.list("here");
        samples.push({ at: Date.now() - began, age: list[0]?.age });
        await new Promise((resolve) => setTimeout(resolve, 1000));
      }
      return samples;
    }, hiddenFor);
    const page = await hidden.evaluate<{ ticks: number[]; states: [number, string][] }>(
      "({ ticks: window.ticks, states: window.states })",
    );
    const hiddenAt = page.states.find(([, state]) => state === "hidden")?.[0] ?? 0;
    const gaps = page.ticks
      .slice(1)
      .map((at, index) => ({ at, gap: Math.round(at - (page.ticks[index] ?? at)) }))
      .filter(({ at }) => at > hiddenAt);
    // When the watcher last heard the hidden page's value, in seconds: each later time is a
    // keep-alive that arrived. Ages count whole seconds, so times a second apart are one.
    const heard: number[] = [];
    for (const sample of seen) {
      if (sample.age === undefined) continue;
      const at = Math.round((sample.at - sample.age) / 1000);
      if (heard.length === 0 || at > (heard.at(-1) as number) + 1) heard.push(at);
    }
    const report: HiddenReport = {
      how,
      states: page.states.map(([at, state]) => [Math.round(at - hiddenAt), state]),
      gaps: {
        max: Math.max(...gaps.map(({ gap }) => gap)),
        afterFiveMinutes: gaps.filter(({ at }) => at - hiddenAt > 300_000).map(({ gap }) => gap),
        byMinute: Array.from({ length: Math.ceil(hiddenFor / 60_000) }, (_, minute) => {
          const within = gaps.filter(({ at }) => Math.floor((at - hiddenAt) / 60_000) === minute);
          return { ticks: within.length, max: Math.max(0, ...within.map(({ gap }) => gap)) };
        }),
      },
      samples: seen.length,
      missing: seen.filter((sample) => sample.age === undefined).map((sample) => sample.at),
      heard,
      intervals: heard.slice(1).map((at, index) => at - (heard[index] ?? at)),
    };
    await testInfo.attach("hidden-tab", {
      body: JSON.stringify(report, null, 2),
      contentType: "application/json",
    });
    console.log(`hidden tab: ${JSON.stringify(report)}`);
    // The page was hidden to the end, and its timers were slowed: a chain of one-second timers
    // that ran on time would say that this browser slowed nothing, and the scenario would show
    // nothing.
    expect(report.states.map(([, state]) => state)).toEqual(["visible", "hidden"]);
    expect(report.gaps.max).toBeGreaterThanOrEqual(1_500);
    expect(report.missing).toEqual([]);
    // Chrome, unlike its headless shell, asks the test origin for a favicon it does not serve.
    expect(watcher.errors.filter((error) => !error.startsWith("Failed to load resource"))).toEqual(
      [],
    );
  } finally {
    await chrome.close();
  }
});
