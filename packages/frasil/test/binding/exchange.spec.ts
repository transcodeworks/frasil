/**
 * Admission through an exchange mailbox at the peer (`frasil-relay`, through the test origin's
 * proxy), between two browsers: the newcomer shows a text, the other browser enters it, both show
 * the same six digits, and the newcomer receives the space, or becomes the person's new device and
 * receives the person's spaces.
 */
import { expect, test } from "@playwright/test";

import { devicePage, reload, uniqueName } from "./harness.js";

for (const kind of ["space", "personal space"] as const) {
  test(`a browser joins a ${kind} through the peer's exchange mailbox`, async ({ browser }) => {
    const alice = await devicePage(browser);
    const bob = await devicePage(browser);
    const aliceName = uniqueName("alice");
    await alice.page.evaluate((name) => window.agent.create(name), aliceName);
    const space =
      kind === "space"
        ? await alice.page.evaluate(() => window.agent.createSpace())
        : (await alice.page.evaluate((name) => window.agent.makePerson(name), aliceName))
            .personalSpace;
    await alice.page.evaluate(() => window.agent.connect());
    await alice.page.evaluate((s) => window.agent.durable(s), space);

    await bob.page.evaluate((name) => window.agent.create(name), uniqueName("bob"));
    // The newcomer is connected to the peer already, as an application connects a device it opens.
    await bob.page.evaluate(() => window.agent.connect());
    const text = await bob.page.evaluate(() => window.agent.joinViaPeer("Bob's browser", 3000));
    expect(text.startsWith("FRASIL-ADMIT:")).toBe(true);

    const joined = bob.page.evaluate(() => window.agent.joined());
    const code = await alice.page.evaluate(([s, t]) => window.agent.admit(s, t, "write"), [
      space,
      text,
    ] as const);
    expect(await joined).toBe(space);
    expect(await bob.page.evaluate(() => window.agent.joinCode)).toBe(code);
    expect(await bob.page.evaluate((s) => window.agent.level(s), space)).toBe("write");
    expect(alice.errors).toEqual([]);
    expect(bob.errors).toEqual([]);
  });
}

test("a browser becomes a person's new device through the peer's exchange mailbox", async ({
  browser,
}) => {
  const alice = await devicePage(browser);
  const phone = await devicePage(browser);
  const aliceName = uniqueName("alice");
  await alice.page.evaluate((name) => window.agent.create(name), aliceName);
  const { person, personalSpace } = await alice.page.evaluate(
    (name) => window.agent.makePerson(name),
    aliceName,
  );
  const space = await alice.page.evaluate(() => window.agent.createSpace());
  const doc = await alice.page.evaluate((s) => window.agent.createDocument(s), space);
  await alice.page.evaluate(([s, d]) => window.agent.edit(s, d, 0, 0, "from alice"), [
    space,
    doc,
  ] as const);
  await alice.page.evaluate(() => window.agent.connect());
  await alice.page.evaluate((s) => window.agent.durable(s), space);
  await alice.page.evaluate((s) => window.agent.durable(s), personalSpace);

  const phoneName = uniqueName("phone");
  await phone.page.evaluate((name) => window.agent.create(name), phoneName);
  await phone.page.evaluate(() => window.agent.connect());
  const text = await phone.page.evaluate(
    ([name, p]) => window.agent.joinPersonViaPeer(name, p, "Phone"),
    [phoneName, person] as const,
  );
  expect(text.startsWith("FRASIL-ADMIT:")).toBe(true);
  const joined = phone.page.evaluate(() => window.agent.joinedPerson());
  const code = await alice.page.evaluate((t) => window.agent.admitDevice(t), text);
  expect(await joined).toEqual([personalSpace, space].sort());
  expect(await phone.page.evaluate(() => window.agent.joinCode)).toBe(code);
  expect(await phone.page.evaluate(() => window.agent.person())).toBe(person);
  await phone.page.evaluate(([s, d]) => window.agent.waitText(s, d, "from alice"), [
    space,
    doc,
  ] as const);

  // Both hold the person's list: the same devices, the phone added by Alice's browser.
  const alices = await alice.page.evaluate(() => window.agent.devices());
  const phones = await phone.page.evaluate(() => window.agent.devices());
  const aliceId = alices.find((device) => device.thisDevice)?.id;
  const phoneId = phones.find((device) => device.thisDevice)?.id;
  expect(alices.map(({ thisDevice: _, ...rest }) => rest)).toEqual([
    { id: aliceId, active: true, addedBy: null },
    { id: phoneId, active: true, addedBy: aliceId },
  ]);
  expect(phones.map(({ thisDevice: _, ...rest }) => rest)).toEqual(
    alices.map(({ thisDevice: _, ...rest }) => rest),
  );
  // Alice made two spaces that grant the person alone before any sheet: the phone cannot tell
  // which is the personal space until it is told, and keeps the answer.
  expect(await phone.page.evaluate(() => window.agent.personalSpace())).toBeNull();
  expect(
    await phone.page.evaluate(
      (s) => window.agent.confirmPersonalSpace(s).catch((error: { code: string }) => error.code),
      "00".repeat(32),
    ),
  ).toBe("unknown_space");
  await phone.page.evaluate((s) => window.agent.confirmPersonalSpace(s), personalSpace);
  expect(await phone.page.evaluate(() => window.agent.personalSpace())).toBe(personalSpace);
  // A sheet made on one shows on the other once the list event arrives.
  expect(await phone.page.evaluate(() => window.agent.recovery())).toEqual({
    sheets: 0,
    passkeys: 0,
    agents: 0,
  });
  await alice.page.evaluate(() => window.agent.createRecoverySheet());
  expect((await alice.page.evaluate(() => window.agent.recovery())).sheets).toBe(1);
  await expect
    .poll(async () => (await phone.page.evaluate(() => window.agent.recovery())).sheets, {
      timeout: 30_000,
    })
    .toBe(1);

  // Its keys were kept naming the person: it opens again as the person's device.
  await phone.page.evaluate(() => window.agent.close());
  await reload(phone.page);
  await phone.page.evaluate((name) => window.agent.open(name), phoneName);
  expect(await phone.page.evaluate(() => window.agent.person())).toBe(person);
  expect(await phone.page.evaluate(() => window.agent.personalSpace())).toBe(personalSpace);
  expect(alice.errors).toEqual([]);
  expect(phone.errors).toEqual([]);
});

test("the admitting browser names the peer as it reaches it, and takes the text as it is", async ({
  browser,
}) => {
  const alice = await devicePage(browser);
  const phone = await devicePage(browser);
  const bob = await devicePage(browser);
  const aliceName = uniqueName("alice");
  await alice.page.evaluate((name) => window.agent.create(name), aliceName);
  const { person } = await alice.page.evaluate((name) => window.agent.makePerson(name), aliceName);
  const space = await alice.page.evaluate(() => window.agent.createSpace());
  await alice.page.evaluate(() => window.agent.connect());
  await alice.page.evaluate((s) => window.agent.durable(s), space);
  // Each page reaches the peer through its own origin; here every page has the same one.
  const peer = await alice.page.evaluate(() => location.origin);

  const phoneName = uniqueName("phone");
  await phone.page.evaluate((name) => window.agent.create(name), phoneName);
  await phone.page.evaluate(() => window.agent.connect());
  const text = await phone.page.evaluate(
    ([name, p]) => window.agent.joinPersonViaPeer(name, p, "Phone"),
    [phoneName, person] as const,
  );
  const finished = phone.page.evaluate(() => window.agent.finishedPerson());
  await alice.page.evaluate(([t, p]) => window.agent.admitDevice(t, p), [text, peer] as const);
  // `finish` names the person and every space that arrived, with none left arriving.
  const personal = await alice.page.evaluate(() => window.agent.personalSpace());
  expect(await finished).toEqual({
    person,
    arrived: [personal, space].sort(),
    arriving: [],
    problem: null,
  });
  expect(await phone.page.evaluate(() => window.agent.person())).toBe(person);

  await bob.page.evaluate((name) => window.agent.create(name), uniqueName("bob"));
  await bob.page.evaluate(() => window.agent.connect());
  const code = await bob.page.evaluate(() => window.agent.joinViaPeer("Bob's browser"));
  const joined = bob.page.evaluate(() => window.agent.joined());
  await alice.page.evaluate(([s, t, p]) => window.agent.admit(s, t, "read", undefined, p), [
    space,
    code,
    peer,
  ] as const);
  expect(await joined).toBe(space);
  expect(await bob.page.evaluate((s) => window.agent.level(s), space)).toBe("read");

  // An origin the device may not connect to is refused, and admits no one.
  const other = await phone.page.evaluate(() => window.agent.joinViaPeer("Other"));
  expect(
    await alice.page.evaluate(
      ([s, t]) =>
        window.agent
          .admit(s, t, "read", undefined, "http://peer.example")
          .catch((error: { code: string }) => error.code),
      [space, other] as const,
    ),
  ).toBe("not_allowed");
  expect(alice.errors).toEqual([]);
  expect(phone.errors).toEqual([]);
  expect(bob.errors).toEqual([]);
});
