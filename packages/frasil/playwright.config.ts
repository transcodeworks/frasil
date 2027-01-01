import { defineConfig } from "@playwright/test";

/**
 * The binding's tests, run on the built package (`dist/`) in Chromium and WebKit:
 *
 * - `scenarios.spec.ts`: devices in pages of their own browser contexts make a space, admit one
 *   another, write Loro documents and sync them through `frasil-relay`, and reload from IndexedDB;
 * - `recovery.spec.ts`: a person who lost their only browser returns on another from the recovery
 *   sheet, through `frasil-relay`;
 * - `personal-space.spec.ts`: a browser knows its person's personal space, after a reload too;
 * - `reconnect.spec.ts`: a peer asks a browser to connect again, and its `PeerStatus` counts it;
 * - `connect-when-reachable.spec.ts`: a browser connects before its peer can be reached, and the
 *   same `Peer` connects once it can;
 * - `network.spec.ts`: a browser's `offline`, `online` and `visibilitychange` events: a WebSocket
 *   open before an `offline` is lost at the `online` after it, and a connection that waits to dial
 *   again dials at once then and when the page is shown;
 * - `reads.spec.ts`: blobs the device does not hold, read through a read's options and through a
 *   reader, under a cache budget, and over a store that refuses writes for quota;
 * - `media.spec.ts`: the media service worker answers Range requests for a minted URL, a
 *   `<video>` element plays and seeks through it, a URL never becomes a document, and servers in
 *   the page, in a dedicated worker and behind an application's own service worker each answer;
 * - `presence.spec.ts`: live channels and presence between browsers, through `frasil-relay`, whose
 *   `ephemeral` extension `peer.mjs` turns on;
 * - `csp.spec.ts`: the Content Security Policy experiment.
 *
 * Firefox is not listed: Playwright's build does not start on the machine this was written on.
 * `FRASIL_TEST_ENGINES=chromium` limits the browsers.
 *
 * Two servers run for the tests, both on loopback: `frasil-relay`, the workspace's peer, on a fresh
 * data directory (`test/binding/peer.mjs`, which builds it); and the test origin, which serves the
 * pages and the package and proxies the peer's routes (`test/binding/serve.mjs`), so pages reach
 * the peer at their own origin. Their ports are chosen here once, in the runner's environment,
 * which the workers inherit.
 */
const port = () => String(20_000 + Math.floor(Math.random() * 20_000));
process.env.FRASIL_TEST_PORT ??= port();
process.env.FRASIL_TEST_PEER_PORT ??= port();

const engines = (process.env.FRASIL_TEST_ENGINES ?? "chromium,webkit").split(",");
const browsers = [
  { name: "chromium", use: { browserName: "chromium" as const } },
  { name: "webkit", use: { browserName: "webkit" as const } },
].filter((project) => engines.includes(project.name));

export default defineConfig({
  testDir: "test/binding",
  timeout: 90_000,
  fullyParallel: true,
  reporter: [["list"]],
  projects: browsers,
  use: { baseURL: `http://127.0.0.1:${process.env.FRASIL_TEST_PORT}` },
  webServer: [
    {
      command: "node test/binding/peer.mjs",
      url: `http://127.0.0.1:${process.env.FRASIL_TEST_PEER_PORT}/healthz`,
      // The first run compiles the peer.
      timeout: 900_000,
      reuseExistingServer: false,
      stdout: "ignore",
      stderr: "pipe",
      gracefulShutdown: { signal: "SIGTERM", timeout: 10_000 },
    },
    {
      command: "node test/binding/serve.mjs",
      url: `http://127.0.0.1:${process.env.FRASIL_TEST_PORT}/runner.html`,
      reuseExistingServer: false,
      stdout: "ignore",
    },
  ],
});
