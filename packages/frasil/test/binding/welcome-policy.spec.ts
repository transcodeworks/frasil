/**
 * A welcome held for the application (admission.md, 3.10, "A welcome held for the application"):
 * a device opened with `welcomePolicy: "holdUnrequested"` holds the space a member of another
 * space admits it to, once its upkeep collects the welcome at the peer and its checks pass. The
 * space is listed by `heldWelcomes` alone, a `"welcomeHeld"` event tells the page, and accepting
 * it makes it the device's. No exchange mailbox is opened: the peer limits how many one source
 * opens.
 */
import { expect, test } from "@playwright/test";
import { devicePage, uniqueName } from "./harness.js";

test("an unrequested welcome is held until the application accepts it", async ({ browser }) => {
  const alice = await devicePage(browser);
  const bob = await devicePage(browser);
  await alice.page.evaluate((name) => window.agent.create(name), uniqueName("policy-a"));
  const b = await bob.page.evaluate(
    (name) => window.agent.create(name, { welcomePolicy: "holdUnrequested" }),
    uniqueName("policy-b"),
  );
  // Alice grants Bob's device a space directly, and Bob follows it.
  const known = await alice.page.evaluate(() => window.agent.createSpace());
  await alice.page.evaluate(([s, id, keys]) => window.agent.grant(s, id, keys), [
    known,
    b.id,
    b.keys,
  ] as const);
  expect(await bob.page.evaluate((s) => window.agent.follow(s), known)).toBe(known);
  await alice.page.evaluate(() => window.agent.connect());
  await bob.page.evaluate(() => window.agent.connect());

  // Bob listens before alice admits it to another space.
  const told = bob.page.evaluate(async () => {
    // @ts-expect-error the harness retains the public Device
    const device = window.agent.device as import("../../src/index.js").Device;
    for await (const event of device.events()) {
      if (event.kind === "welcomeHeld") return event.welcome.space;
    }
    return undefined;
  });
  const other = await alice.page.evaluate(() => window.agent.createSpace());
  await alice.page.evaluate(
    async ({ known, other, member }) => {
      // @ts-expect-error the harness retains the public Device
      const device = window.agent.device as import("../../src/index.js").Device;
      await (await device.space(other)).admitMember(known, member, "read");
    },
    { known, other, member: b.id },
  );
  const held = await bob.page.evaluate(async (other) => {
    // @ts-expect-error the harness retains the public Device
    const device = window.agent.device as import("../../src/index.js").Device;
    for (const started = Date.now(); Date.now() - started < 30_000; ) {
      const held = await device.heldWelcomes();
      if (held.length > 0) {
        const listed = (await device.spaces()).some((space) => space.id === other);
        const opened = await device
          .space(other)
          .then(() => "opened")
          .catch((error: { code?: string }) => error.code);
        return { held, listed, opened };
      }
      await new Promise((resolve) => setTimeout(resolve, 50));
    }
    return undefined;
  }, other);
  expect(held?.held.length).toBe(1);
  expect(held?.held[0]?.space).toBe(other);
  expect(held?.held[0]?.level).toBe("read");
  expect(typeof held?.held[0]?.granter).toBe("string");
  expect(held?.held[0]?.unhosted).toBe(false);
  expect(held?.listed).toBe(false);
  expect(held?.opened).toBe("unknown_space");
  expect(await told).toBe(other);

  const accepted = await bob.page.evaluate(async (other) => {
    // @ts-expect-error the harness retains the public Device
    const device = window.agent.device as import("../../src/index.js").Device;
    const space = await device.acceptWelcome(other);
    return { level: await space.level(), held: await device.heldWelcomes() };
  }, other);
  expect(accepted).toEqual({ level: "read", held: [] });
  for (const page of [alice, bob]) await page.page.evaluate(() => window.agent.close());
});
