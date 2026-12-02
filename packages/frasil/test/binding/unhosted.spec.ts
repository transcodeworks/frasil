import { expect, test } from "@playwright/test";
import { devicePage, uniqueName } from "./harness.js";

test("an unhosted space stays in the browser, and what needs a peer or a member rejects at once", async ({
  browser,
}) => {
  const alice = await devicePage(browser);
  await alice.page.evaluate((name) => window.agent.create(name), uniqueName("unhosted"));
  await alice.page.evaluate(() => window.agent.connect());
  const steps = await alice.page.evaluate(async () => {
    // @ts-expect-error the harness keeps the public device for scenarios
    const device = window.agent.device as import("../../src/index.js").Device;
    const hosted = await device.createSpace();
    const space = await device.createUnhostedSpace();
    const out: string[] = [];
    out.push(`unhosted ${await space.isUnhosted()} ${await hosted.isUnhosted()}`);
    const records = space.createRecords();
    await records.write((tx: import("../../src/index.js").Transaction) => {
      tx.insert("rows", "kept here");
    });
    out.push(`rows ${(await records.rows("rows")).size}`);
    const code = async (call: () => Promise<unknown>) => {
      const started = Date.now();
      try {
        await call();
        return "done";
      } catch (error) {
        const elapsed = Date.now() - started;
        return `${(error as { code: string }).code}${elapsed < 2_000 ? "" : " late"}`;
      }
    };
    out.push(`admit ${await code(() => space.admit("123456", "write", "Alice", () => true))}`);
    out.push(`admitMember ${await code(() => space.admitMember(hosted.id, device.id, "write"))}`);
    return out;
  });
  expect(steps).toEqual([
    "unhosted true false",
    "rows 1",
    "admit unhosted",
    "admitMember unhosted",
  ]);
  await alice.page.evaluate(() => window.agent.close());
  await alice.page.context().close();
});
