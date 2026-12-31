/**
 * Live channels and presence on one device in memory, from the built package: names, limits and
 * targets are refused before anything is sent, a value is kept and read back, presence gives this
 * device's own entry, and a document's channel is apart from the space's. Their types, and the
 * guide's browser examples (docs/live.md), are checked by the type check. Delivery between devices
 * is tested in browsers against a peer (`test/binding/presence.spec.ts`).
 */
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { afterAll, beforeAll, describe, expect, expectTypeOf, it } from "vitest";
import type * as F from "../../src/index.js";

type Frasil = typeof import("../../src/index.js");
const dist = fileURLToPath(new URL("../../dist/", import.meta.url));
let frasil: Frasil;
let device: F.Device;

beforeAll(async () => {
  frasil = (await import(join(dist, "index.js"))) as Frasil;
  device = await frasil.Device.open(
    frasil.Storage.memory(),
    crypto.getRandomValues(new Uint8Array(32)),
  );
});

afterAll(async () => {
  await device.close();
});

/** The code of the error `body` throws or rejects with. */
async function code(body: () => unknown): Promise<string | undefined> {
  try {
    await body();
  } catch (error) {
    return (error as F.FrasilError).code;
  }
  return undefined;
}

/** Resolves with the store's first ready snapshot. */
function ready<T>(store: F.Observable<T>): Promise<T> {
  return new Promise((resolve) => {
    const check = () => {
      const now = store.get();
      if (now.status === "ready") {
        stop();
        resolve(now.value as T);
      }
    };
    const stop = store.subscribe(check);
    check();
  });
}

describe("channels", () => {
  it("refuse a name the channel refuses, before anything is sent", async () => {
    const space = await device.createSpace();
    for (const name of ["", " \t", "a\u0001b", "frasil/nonce", "x".repeat(65), "é".repeat(33)]) {
      expect(await code(() => space.channel(name)), JSON.stringify(name)).toBe("invalid_input");
      expect(await code(() => space.rawChannel(name))).toBe("invalid_input");
    }
    expect(space.channel("x".repeat(64))).toBeInstanceOf(frasil.Channel);
    expect(space.channel("frasilish")).toBeInstanceOf(frasil.Channel);
  });

  it("keep this device's value, read back from its JSON, until it is cleared", async () => {
    const space = await device.createSpace();
    const cursors = space.channel<{ x: number; y: number }>("cursor");
    expect(cursors.mine()).toBeUndefined();
    await cursors.set({ x: 120, y: 48.5 });
    expect(cursors.mine()).toEqual({ x: 120, y: 48.5 });
    // Another handle of the same name sees the same value: it belongs to the device.
    expect(space.channel<{ x: number }>("cursor").mine()).toEqual({ x: 120, y: 48.5 });
    // The JSON goes out as it is: a Date as its text.
    const when = space.channel<unknown>("when");
    await when.set({ at: new Date(0) });
    expect(when.mine()).toEqual({ at: "1970-01-01T00:00:00.000Z" });
    await cursors.clear();
    expect(cursors.mine()).toBeUndefined();
    // Lists hold the other devices only.
    expect(await cursors.values()).toEqual([]);
    expect(await ready(cursors.watch())).toEqual([]);
    expect(cursors.watch()).toBe(cursors.watch());
    expect(cursors.invalidCount()).toBe(0);
  });

  it("refuse data with no JSON, and over 16,384 bytes of it", async () => {
    const space = await device.createSpace();
    const channel = space.channel<unknown>("data");
    expect(await code(() => channel.set(undefined))).toBe("invalid_input");
    expect(await code(() => channel.send(10n))).toBe("invalid_input");
    expect(await code(() => channel.set(() => 1))).toBe("invalid_input");
    // A string's JSON is its text and two quotes.
    await channel.set("a".repeat(16_382));
    expect(await code(() => channel.set("a".repeat(16_383)))).toBe("too_large");
    expect(await code(() => channel.send("a".repeat(16_383)))).toBe("too_large");
    // Multi-byte text counts in UTF-8 bytes.
    expect(await code(() => channel.set("é".repeat(8_192)))).toBe("too_large");
    // The previous value stays.
    expect((channel.mine() as string).length).toBe(16_382);
  });

  it("keep at most 31 values of a device in a space", async () => {
    const space = await device.createSpace();
    for (let index = 0; index < 31; index += 1) {
      await space.channel<number>(`value ${index}`).set(index);
    }
    expect(await code(() => space.channel<number>("one more").set(31))).toBe("too_large");
    // A document's channel is one more value in the space.
    const note = space.createDocument();
    expect(await code(() => note.channel<number>("value 0").set(0))).toBe("too_large");
    // Setting one of the 31 again is no new value.
    await space.channel<number>("value 0").set(100);
    await space.channel<number>("value 30").clear();
    await space.channel<number>("one more").set(31);
  });

  it("send to 1 to 16 devices, and refuse a target that is not an ID", async () => {
    const space = await device.createSpace();
    const ping = space.channel<string>("ping");
    expect(await code(() => ping.sendTo([], "hi"))).toBe("invalid_input");
    expect(await code(() => ping.sendTo(["not an id"], "hi"))).toBe("invalid_input");
    const others: F.MemberId[] = [];
    for (let index = 0; index < 17; index += 1) {
      const other = await frasil.Device.open(
        frasil.Storage.memory(),
        crypto.getRandomValues(new Uint8Array(32)),
      );
      others.push(other.id);
      await other.close();
    }
    expect(await code(() => ping.sendTo(others, "hi"))).toBe("invalid_input");
    // Nobody is connected: the message is gone, and that is no error.
    await ping.sendTo(others.slice(0, 16), "hi");
    // The same device twice is one target.
    await ping.sendTo([...others.slice(0, 16), others[0] as F.MemberId], "hi");
    await ping.send("hi");
    const stop = await ping.subscribe(() => {});
    stop();
  });

  it("narrow to a document apart from the space's", async () => {
    const space = await device.createSpace();
    const note = space.createDocument();
    const onSpace = space.channel<string>("cursor");
    const onNote = note.channel<string>("cursor");
    await onNote.set("in the note");
    expect(onSpace.mine()).toBeUndefined();
    expect(onSpace.scoped(note.id).mine()).toBe("in the note");
    await onSpace.set("in the space");
    expect(onNote.mine()).toBe("in the note");
    expect(await code(() => onSpace.scoped("not a stream"))).toBe("invalid_input");
  });

  it("carry bytes on a raw channel, which refuses an empty value", async () => {
    const space = await device.createSpace();
    const raw = space.rawChannel("bytes");
    expect(await code(() => raw.set(new Uint8Array()))).toBe("invalid_input");
    await raw.set(new Uint8Array([0, 255]));
    expect(raw.mine()).toEqual(new Uint8Array([0, 255]));
    // The typed channel of the name reads the bytes as JSON, or not at all.
    expect(space.channel<unknown>("bytes").mine()).toBeUndefined();
    await raw.set(new TextEncoder().encode('{"a":1}'));
    expect(space.channel<unknown>("bytes").mine()).toEqual({ a: 1 });
    raw.free();
    expect(await code(() => raw.mine())).toBe("disposed");
  });
});

describe("the store of watch", () => {
  it("loads, tells its listener of the first list, and is the handle's own", async () => {
    const space = await device.createSpace();
    const cursors = space.channel<{ x: number }>("cursor");
    const store = cursors.watch();
    expect(store.get()).toEqual({ status: "loading", value: undefined });
    let calls = 0;
    const stop = store.subscribe(() => {
      calls += 1;
    });
    expect(await ready(store)).toEqual([]);
    expect(calls).toBe(1);
    // This device's own value is no change to the list of the others.
    await cursors.set({ x: 1 });
    await new Promise((resolve) => setTimeout(resolve, 50));
    expect(calls).toBe(1);
    expect(store.get()).toEqual({ status: "ready", value: [] });
    stop();
    stop();
    // Each call of `channel` or `presence` is a new handle, with a store of its own.
    expect(space.channel("cursor").watch()).not.toBe(store);
    expect(space.presence().watch()).not.toBe(space.presence().watch());
    const here = space.presence();
    expect(here.watch()).toBe(here.watch());
  });

  it("lets its listener set a value", async () => {
    const space = await device.createSpace();
    const cursors = space.channel<{ x: number }>("cursor");
    const store = cursors.watch();
    const set = new Promise<void>((resolve, reject) => {
      const stop = store.subscribe(() => {
        stop();
        cursors.set({ x: 7 }).then(resolve, reject);
      });
    });
    await set;
    expect(cursors.mine()).toEqual({ x: 7 });
  });

  it("is refused once its handle is freed, and a subscription with it", async () => {
    const space = await device.createSpace();
    const cursors = space.channel<{ x: number }>("cursor");
    const store = cursors.watch();
    cursors.free();
    expect(await code(() => store.subscribe(() => {}))).toBe("disposed");
    expect(await code(() => cursors.subscribe(() => {}))).toBe("disposed");
    expect(await code(() => cursors.set({ x: 1 }))).toBe("disposed");
  });
});

describe("what a browser writes", () => {
  it("is JSON.stringify's text, which says some data in a way a typed channel in Rust refuses", async () => {
    const space = await device.createSpace();
    const forms = space.channel<unknown>("forms");
    const written = async (value: unknown): Promise<string> => {
      await forms.set(value);
      return new TextDecoder().decode(space.rawChannel("forms").mine());
    };
    // A whole number has no fraction: an integer or a float field in Rust reads it.
    expect(await written({ x: 120, y: 48.5 })).toBe('{"x":120,"y":48.5}');
    // What follows is sent, and a Rust device reads it only into a type that allows for it
    // (docs/live.md, "In a browser").
    expect(await written({ x: Number.NaN, y: Number.POSITIVE_INFINITY })).toBe(
      '{"x":null,"y":null}',
    );
    expect(await written({ a: undefined, b: 1 })).toBe('{"b":1}');
    expect(await written(new Uint8Array([1, 2]))).toBe('{"0":1,"1":2}');
    expect(await written({ m: new Map([[1, 2]]), s: new Set([1]) })).toBe('{"m":{},"s":{}}');
    expect(await written(2 ** 53 + 1)).toBe("9007199254740992");
    expect(await written("a\ud83d")).toBe('"a\\ud83d"');
    expect(await written(new Date(0))).toBe('"1970-01-01T00:00:00.000Z"');
  });

  it("says what is too large in the channel's own terms", async () => {
    const space = await device.createSpace();
    const channel = space.channel<string>("data");
    const error = await channel.set("a".repeat(16_383)).then(
      () => undefined,
      (thrown: F.FrasilError) => thrown,
    );
    expect(error).toBeInstanceOf(frasil.FrasilError);
    expect(error?.code).toBe("too_large");
    expect(error?.class).toBe("TooLarge");
    expect(error?.message).toContain("16,384 bytes");
    expect(error?.whatToDo).toContain("send less");
    expect(error?.whatToDo).not.toContain("protocol");
    for (const send of [
      () => channel.send("a".repeat(16_383)),
      () => channel.sendTo([device.id], "a".repeat(16_383)),
    ]) {
      const sent = await send().then(
        () => undefined,
        (thrown: F.FrasilError) => thrown,
      );
      expect(sent?.whatToDo).toContain("send less");
    }
  });
});

describe("presence", () => {
  it("gives this device's own entry while it is entered, and lists only the others", async () => {
    const space = await device.createSpace();
    const here = space.presence<{ name: string }>();
    expect(here.mine()).toBeUndefined();
    expect(await here.me()).toBeUndefined();
    await here.enter({ name: "Ada" });
    expect(here.mine()).toEqual({ name: "Ada" });
    expect(await here.me()).toEqual({
      from: { device: device.id, level: "administer" },
      data: { name: "Ada" },
      age: 0,
    });
    // Presence is the channel named `presence`.
    expect(space.channel<{ name: string }>("presence").mine()).toEqual({ name: "Ada" });
    expect(await here.list()).toEqual([]);
    expect(await ready(here.watch())).toEqual([]);
    // A document's presence is apart.
    const note = space.createDocument();
    expect(await note.presence<{ name: string }>().me()).toBeUndefined();
    expect(await here.scoped(note.id).me()).toBeUndefined();
    await here.leave();
    expect(await here.me()).toBeUndefined();
    expect(here.invalidCount()).toBe(0);
    here.free();
    expect(here.isDisposed).toBe(true);
    expect(await code(() => here.mine())).toBe("disposed");
  });
});

describe("types", () => {
  it("are what the guide says", () => {
    expectTypeOf<F.Space["channel"]>().returns.toEqualTypeOf<F.Channel<unknown>>();
    expectTypeOf<F.Channel<number>["mine"]>().returns.toEqualTypeOf<number | undefined>();
    expectTypeOf<F.Channel<number>["values"]>().returns.toEqualTypeOf<
      Promise<F.ChannelValue<number>[]>
    >();
    expectTypeOf<F.Channel<number>["watch"]>().returns.toEqualTypeOf<
      F.Observable<F.ChannelValue<number>[]>
    >();
    expectTypeOf<F.Channel<number>["subscribe"]>().returns.toEqualTypeOf<Promise<() => void>>();
    expectTypeOf<F.Channel<number>["subscribe"]>()
      .parameter(0)
      .toEqualTypeOf<(message: F.Message<number>) => void>();
    expectTypeOf<F.Channel<number>["scoped"]>().returns.toEqualTypeOf<F.Channel<number>>();
    expectTypeOf<F.RawChannel["mine"]>().returns.toEqualTypeOf<Uint8Array | undefined>();
    expectTypeOf<F.RawChannel["set"]>().parameter(0).toEqualTypeOf<Uint8Array>();
    expectTypeOf<F.Presence<string>["me"]>().returns.toEqualTypeOf<
      Promise<F.ChannelValue<string> | undefined>
    >();
    expectTypeOf<F.Presence<string>["list"]>().returns.toEqualTypeOf<
      Promise<F.ChannelValue<string>[]>
    >();
    expectTypeOf<F.LoroDocument["presence"]>().returns.toEqualTypeOf<F.Presence<unknown>>();
    expectTypeOf<F.Sender>().toEqualTypeOf<{
      readonly device: F.MemberId;
      readonly person?: F.PersonId;
      readonly level: F.Level;
    }>();
    expectTypeOf<F.ChannelValue<boolean>["age"]>().toEqualTypeOf<number>();
    expectTypeOf<"too_large">().toExtend<F.KnownErrorCode>();
    // A parser decides the type; a function or a Standard Schema validator fits.
    expectTypeOf<F.ChannelParser<number>>().toExtend<
      F.StandardSchemaV1<unknown, number> | ((data: unknown) => number)
    >();
  });

  it("refuse what does not fit", () => {
    const refused = (space: F.Space, note: F.LoroDocument) => {
      const cursors = space.channel<{ x: number; y: number }>("cursor");
      // @ts-expect-error a value of another type
      void cursors.set({ x: "1", y: 2 });
      // @ts-expect-error the targets are an array of IDs
      void cursors.sendTo("device", { x: 1, y: 2 });
      // @ts-expect-error a raw channel carries bytes
      void space.rawChannel("bytes").send("text");
      // @ts-expect-error presence has no `set`: it enters
      void note.presence<string>().set("here");
      // @ts-expect-error a parser returns the channel's type
      space.channel<number>("n", { parse: (data: unknown) => String(data) });
    };
    expect(typeof refused).toBe("function");
  });
});

// ---- The guide's browser examples (docs/live.md, "In a browser"), compiled ----------------------

describe("the guide's examples", () => {
  it("compile", () => {
    for (const example of [cursorsExample, typingExample, presenceExample, messagesExample]) {
      expect(typeof example).toBe("function");
    }
  });
});

declare const board: F.LoroDocument;
declare const chat: F.Space;
declare const note: F.LoroDocument;
declare const canvas: HTMLCanvasElement;
declare const input: HTMLInputElement;
declare function drawCursor(device: F.MemberId, x: number, y: number): void;
declare function showTyping(who: F.MemberId[]): void;
declare function showAvatars(entries: { name: string; level: F.Level }[]): void;

/** Cursors on a board. */
function cursorsExample(): () => Promise<void> {
  const cursors = board.channel<{ x: number; y: number }>("cursor");
  // On every pointer move: at most 30 frames a second leave, the latest value winning.
  canvas.onpointermove = (event) => void cursors.set({ x: event.offsetX, y: event.offsetY });

  const store = cursors.watch();
  const stop = store.subscribe(() => {
    for (const cursor of store.get().value ?? []) {
      drawCursor(cursor.from.device, cursor.data.x, cursor.data.y);
    }
  });

  // When the board closes:
  return async () => {
    stop();
    await cursors.clear();
    cursors.free();
  };
}

/** A typing indicator in a chat. */
function typingExample(): void {
  const typing = chat.channel<boolean>("typing");
  let idle: ReturnType<typeof setTimeout> | undefined;
  input.oninput = () => {
    void typing.set(true);
    clearTimeout(idle);
    idle = setTimeout(() => void typing.clear(), 3000);
  };

  const store = typing.watch();
  store.subscribe(() => {
    showTyping((store.get().value ?? []).map((value) => value.from.person ?? value.from.device));
  });
}

/** Who has a note open. */
async function presenceExample(): Promise<() => Promise<void>> {
  const here = note.presence<{ name: string; colour: string }>();
  await here.enter({ name: "Ada", colour: "#7a5cff" });

  const store = here.watch();
  const stop = store.subscribe(async () => {
    // This device first, then the others: a list never holds this device.
    const me = await here.me();
    const everyone = [...(me ? [me] : []), ...(store.get().value ?? [])];
    showAvatars(everyone.map((entry) => ({ name: entry.data.name, level: entry.from.level })));
  });

  // When the note closes:
  return async () => {
    stop();
    await here.leave();
    here.free();
  };
}

/** Messages, to everyone and to one device. */
async function messagesExample(target: F.MemberId): Promise<() => void> {
  const pings = chat.channel<{ text: string }>("ping");
  const stop = await pings.subscribe((message) => {
    console.log(message.from.device, message.data.text);
  });
  await pings.send({ text: "to everyone connected" });
  await pings.sendTo([target], { text: "to one device" });
  return stop;
}
