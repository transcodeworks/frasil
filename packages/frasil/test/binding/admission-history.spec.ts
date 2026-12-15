/**
 * The history a newcomer is admitted with (roster.md, 2.3 Changes, "History"): with no `history`,
 * `space.admit` admits it "with history", and it reads a file put before its admission; with
 * `history: "from-now-on"`, it starts from a snapshot, lists that file, and its read rejects with
 * `sealed`.
 */
import { expect, test } from "@playwright/test";

import { devicePage, uniqueName } from "./harness.js";

type DevicePage = Awaited<ReturnType<typeof devicePage>>;

const CASES = [
  { history: undefined, read: "the file's bytes" },
  { history: "from-now-on", read: "sealed" },
] as const;

/** Alice's space, with a file put before anyone joins, durable at the test origin's peer. */
async function spaceWithAFile(alice: DevicePage) {
  await alice.page.evaluate((name) => window.agent.create(name), uniqueName("alice"));
  const space = await alice.page.evaluate(() => window.agent.createSpace());
  const put = await alice.page.evaluate((s) => window.agent.putBlob(s, 3000), space);
  await alice.page.evaluate(() => window.agent.connect());
  await alice.page.evaluate((s) => window.agent.durable(s), space);
  return { space, put };
}

/** Waits until `bob` reads the file `put` as `read` says. */
async function reads(
  bob: DevicePage,
  space: string,
  put: { stream: string; blob: string; digest: string },
  read: (typeof CASES)[number]["read"],
) {
  const expected = read === "sealed" ? "sealed" : put.digest;
  await expect
    .poll(
      () =>
        bob.page.evaluate(([s, st, b]) => window.agent.blobRead(s, st, b), [
          space,
          put.stream,
          put.blob,
        ] as const),
      { timeout: 30_000 },
    )
    .toBe(expected);
}

for (const { history, read } of CASES) {
  test(`a newcomer admitted through the mailbox with history ${history ?? "unset"} reads ${read}`, async ({
    browser,
  }) => {
    const alice = await devicePage(browser);
    const bob = await devicePage(browser);
    const { space, put } = await spaceWithAFile(alice);

    await bob.page.evaluate((name) => window.agent.create(name), uniqueName("bob"));
    await bob.page.evaluate(() => window.agent.connect());
    const text = await bob.page.evaluate(() => window.agent.joinViaPeer("Bob's browser"));
    const joined = bob.page.evaluate(() => window.agent.joined());
    await alice.page.evaluate(([s, t, h]) => window.agent.admit(s, t, "write", h), [
      space,
      text,
      history,
    ] as const);
    expect(await joined).toBe(space);
    await reads(bob, space, put, read);
    expect(alice.errors).toEqual([]);
    expect(bob.errors).toEqual([]);
  });
}
