/**
 * Named live channels and presence (ext-ephemeral.md): messages and one value per device, under a
 * name, sealed under the space's key and never stored.
 *
 * - **Names.** A channel's name is 1 to 64 bytes of UTF-8, with no control character, not only
 *   white space, and not beginning `frasil/`. A channel narrowed to a stream and the unnarrowed one
 *   are apart.
 * - **Messages** go to the members connected now, are lost when nobody is, and are never sent
 *   again.
 * - **Values** are one per device under the name and stream, the latest kept. A device sends at
 *   most 30 frames a second of one value, the latest set winning, and sends each value it has set
 *   again every 15 seconds. A value not heard for 75 seconds is not shown; one whose connection is
 *   lost goes at once, or after 17 seconds while another path may still carry its sender.
 * - **Data** of a {@link Channel} is JSON: the UTF-8 of `JSON.stringify`, at most 16,384 bytes,
 *   as the Rust crate's typed channel writes it, so a browser and a native device read each other.
 *   A {@link RawChannel} carries bytes.
 *
 * @module
 */

import type { MemberId, PersonId } from "./device.js";
import { FrasilError } from "./errors.js";
import { type Observable, observe } from "./observe.js";
import { call, callAsync, disposeSymbol, follow, Handle, type raw } from "./runtime.js";
import type { Level } from "./space.js";
import type { StandardSchemaV1, StreamId } from "./streams.js";

/**
 * Who sent a message or holds a value. The frame is signed by the device and checked before
 * delivery, so `device` cannot be forged by another member.
 */
export interface Sender {
  /** The device. */
  readonly device: MemberId;
  /**
   * The person the device belongs to, when a person the space grants lists the device in this
   * device's view; absent for a device the space grants by itself, and for a guest.
   */
  readonly person?: PersonId;
  /** The device's level in this device's view when it was read; `"read"` when it cannot find it. */
  readonly level: Level;
}

/** A message another device sent on a channel. */
export interface Message<T> {
  /** Who sent it. */
  readonly from: Sender;
  /** What it carries. */
  readonly data: T;
}

/** A device's value on a channel, as this device holds it. */
export interface ChannelValue<T> {
  /** Who holds it. */
  readonly from: Sender;
  /** The value. */
  readonly data: T;
  /** How long ago, in milliseconds, this device last heard it, set or kept alive. */
  readonly age: number;
}

/**
 * How a {@link Channel} reads what other devices send: a Standard Schema validator, or a function
 * that returns the data or throws. Without one, JSON is taken to be `T` as it is.
 */
export type ChannelParser<T> = StandardSchemaV1<unknown, T> | ((data: unknown) => T);

/** How a {@link Channel} or {@link Presence} reads data. */
export interface ChannelOptions<T> {
  /**
   * Checks and returns what another device sent, or throws. What it refuses, and data that is not
   * JSON, is skipped and counted in `invalidCount()`.
   */
  readonly parse?: ChannelParser<T>;
}

/** A sender, as the module gives it. */
interface RawSender {
  device: MemberId;
  person: PersonId | undefined;
  level: Level;
}

/** A message, as the module gives it. */
interface RawMessage {
  from: RawSender;
  data: Uint8Array;
}

/** A value, as the module gives it. */
interface RawValue {
  from: RawSender;
  data: Uint8Array;
  age: number;
}

const encoder = new TextEncoder();
const decoder = new TextDecoder("utf-8", { fatal: true });

/** `data` as the UTF-8 of its JSON, or `invalid_input` for data that has none. */
function json(data: unknown): Uint8Array {
  let text: string | undefined;
  let cause: unknown;
  try {
    text = JSON.stringify(data);
  } catch (error) {
    cause = error;
  }
  if (text === undefined) {
    throw new FrasilError("invalid_input", "The data does not encode as JSON.", { cause });
  }
  return encoder.encode(text);
}

/**
 * Sends a message or sets a value. `too_large` is said in the channel's own terms: the advice of
 * its class speaks of the protocol, and what is wrong is the size of the data or how many values
 * the device keeps.
 */
async function sent(body: () => Promise<void>): Promise<void> {
  try {
    await callAsync(body);
  } catch (error) {
    if (!(error instanceof FrasilError) || error.code !== "too_large") throw error;
    throw new FrasilError(
      "too_large",
      "The data is over 16,384 bytes, or this device already keeps 31 values in the space.",
      {
        class: "TooLarge",
        whatToDo: "send less in one message or value, or clear a value this device no longer needs",
        cause: error,
      },
    );
  }
}

/** A sender as the package gives it: `person` only when it is known. */
function senderOf(from: RawSender): Sender {
  return from.person === undefined
    ? { device: from.device, level: from.level }
    : { device: from.device, person: from.person, level: from.level };
}

/** Bytes as text, for comparing a value counted as invalid with the next one. */
function key(data: Uint8Array): string {
  return Array.from(data, (byte) => byte.toString(16).padStart(2, "0")).join("");
}

/** This device's own JSON as `T`, unchecked as the device wrote it; `undefined` when it is not. */
function ownJson<T>(data: Uint8Array): T | undefined {
  try {
    return JSON.parse(decoder.decode(data)) as T;
  } catch {
    return undefined;
  }
}

/** A failed read, so that one that throws `undefined` is told apart from one that returns it. */
const refused: unique symbol = Symbol("refused");

/**
 * Reads JSON as `T` with a parser, or as it is without one; {@link refused} for data that is not
 * UTF-8 JSON, or that the parser refuses.
 */
function readerOf<T>(parse?: ChannelParser<T>): (data: Uint8Array) => Promise<T | typeof refused> {
  return async (data) => {
    let parsed: unknown;
    try {
      parsed = JSON.parse(decoder.decode(data));
    } catch {
      return refused;
    }
    if (parse === undefined) return parsed as T;
    try {
      if (typeof parse === "function") return parse(parsed);
      const result = await parse["~standard"].validate(parsed);
      return result.issues === undefined ? result.value : refused;
    } catch {
      return refused;
    }
  };
}

/** A channel handle's count of what it skipped, shared by the handles that read it. */
class Skipped {
  count = 0;
  /** The value of each device last counted, so that a value read again is counted once. */
  readonly values = new Map<MemberId, string>();

  value(device: MemberId, data: Uint8Array): void {
    const seen = key(data);
    if (this.values.get(device) !== seen) {
      this.values.set(device, seen);
      this.count += 1;
    }
  }
}

/**
 * The calls a typed channel and a raw one share, over the module's channel: `T` is the data, JSON
 * of it for a {@link Channel}, bytes for a {@link RawChannel}.
 */
abstract class ChannelBase<T> extends Handle<raw.Channel> {
  readonly #read: (data: Uint8Array) => Promise<T | typeof refused>;
  readonly #readOwn: (data: Uint8Array) => T | undefined;
  readonly #write: (data: T) => Uint8Array;
  /** @internal */
  protected readonly skipped = new Skipped();
  #watch: Observable<ChannelValue<T>[]> | undefined;

  /** @internal */
  protected constructor(
    value: raw.Channel,
    name: string,
    read: (data: Uint8Array) => Promise<T | typeof refused>,
    readOwn: (data: Uint8Array) => T | undefined,
    write: (data: T) => Uint8Array,
  ) {
    super(value, name);
    this.#read = read;
    this.#readOwn = readOwn;
    this.#write = write;
  }

  /** Values as the module gives them, each read as `T`; those that do not are skipped. */
  async #decode(list: RawValue[]): Promise<ChannelValue<T>[]> {
    const out: ChannelValue<T>[] = [];
    for (const held of list) {
      const data = await this.#read(held.data);
      if (data === refused) this.skipped.value(held.from.device, held.data);
      else out.push({ from: senderOf(held.from), data, age: held.age });
    }
    return out;
  }

  /**
   * Sends a message to every member connected now. It may be lost, and it is lost when nobody is
   * connected. Rejects with `too_large` when its data (a {@link Channel}'s JSON) is over 16,384
   * bytes, `invalid_input` for data that has no JSON, `not_allowed` while the device holds no
   * current key of the space, and `left`, `session_ended`, `window_elapsed` or `not_online` while
   * the device may not write.
   */
  send(data: T): Promise<void> {
    const bytes = this.#write(data);
    return sent(() => this.raw().send(bytes) as Promise<void>);
  }

  /**
   * Sends a message to 1 to 16 devices only; `invalid_input` for no device or more than 16.
   *
   * Targets choose which devices are delivered the message; they are not a secret among members.
   * The message is sealed under the space's key, as every frame of the channel is, so a member's
   * device that receives it can open it. Never send to some members what the others must not
   * read. A device that is not connected receives nothing, and nothing says so.
   */
  sendTo(devices: readonly MemberId[], data: T): Promise<void> {
    const bytes = this.#write(data);
    return sent(() => this.raw().sendTo([...devices], bytes) as Promise<void>);
  }

  /**
   * Calls `callback` with each message another device sends on this channel, never this device's
   * own, in the order they arrive. Resolves, with the function that stops it, once it follows the
   * channel: every message that arrives after that is delivered, and none from before. A reader
   * that falls behind skips what it missed: the device keeps the last 256 frames it accepted, of
   * every channel together. `onError` gets the error that ends it, if any.
   */
  async subscribe(
    callback: (message: Message<T>) => void,
    onError?: (error: unknown) => void,
  ): Promise<() => void> {
    const messages = await callAsync(() => this.raw().subscribe() as Promise<raw.Messages>);
    let stopped = false;
    let delivered: Promise<void> = Promise.resolve();
    const stop = follow<RawMessage>(
      messages,
      (message) => {
        // Messages are handed on in the order they arrived, each once it has been read; what the
        // callback throws is reported as uncaught, and the next message is still handed on.
        delivered = delivered
          .then(async () => {
            const read = await this.#read(message.data);
            if (stopped) return;
            if (read === refused) this.skipped.count += 1;
            else callback({ from: senderOf(message.from), data: read });
          })
          .catch((error: unknown) => {
            queueMicrotask(() => {
              throw error;
            });
          });
      },
      onError,
    );
    return () => {
      stopped = true;
      stop();
    };
  }

  /**
   * Sets this device's value. Other devices keep the latest, and a device that connects later
   * receives it. The value is kept first and sent as soon as it can be, so it is safe to call while
   * offline, and as often as a pointer moves: at most 30 frames a second leave, a newer value taking
   * the place of one that has not left yet. Rejects with `too_large` when its data (a
   * {@link Channel}'s JSON) is over 16,384 bytes or the device already keeps 31 values in the
   * space, and `invalid_input` for data that has no JSON or, on a {@link RawChannel}, is empty.
   */
  set(value: T): Promise<void> {
    const bytes = this.#write(value);
    return sent(() => this.raw().set(bytes) as Promise<void>);
  }

  /** Clears this device's value. Other devices drop it at once. */
  clear(): Promise<void> {
    return callAsync(() => this.raw().clear() as Promise<void>);
  }

  /** This device's own value, if it has set one; a {@link Channel} reads it back from its JSON. */
  mine(): T | undefined {
    const data = call(() => this.raw().mine() as Uint8Array | undefined);
    return data === undefined ? undefined : this.#readOwn(data);
  }

  /** @internal This device's own value as an entry, as {@link Presence.me} gives it. */
  async own(): Promise<ChannelValue<T> | undefined> {
    const own = await callAsync(() => this.raw().me() as Promise<RawValue | undefined>);
    const data = own && this.#readOwn(own.data);
    return own && data !== undefined ? { from: senderOf(own.from), data, age: own.age } : undefined;
  }

  /**
   * The other devices' values as held now, in device ID order: never this device's own, nor a
   * value not heard for 75 seconds.
   */
  async values(): Promise<ChannelValue<T>[]> {
    return this.#decode(await callAsync(() => this.raw().values() as Promise<RawValue[]>));
  }

  /**
   * {@link Channel.values} as a store: read once subscribed, and again after each change, a device
   * that comes or goes or new data, not a value kept alive, so each `age` is as of its list. The
   * same handle gives the same store. `channel()` and `presence()` make a new handle at each call,
   * and so a new store: keep the handle, as in `useMemo`, and ask it for its store.
   *
   * ```ts
   * const store = cursors.watch();
   * store.subscribe(() => draw(store.get().value ?? []));
   * ```
   */
  watch(): Observable<ChannelValue<T>[]> {
    if (this.#watch !== undefined) return this.#watch;
    let latest: Promise<ChannelValue<T>[]> | undefined;
    this.#watch = observe(
      () => latest ?? this.values(),
      (wake, fail) => {
        latest = undefined;
        return follow<RawValue[]>(
          call(() => this.raw().watch()),
          (list) => {
            latest = this.#decode(list);
            wake();
          },
          fail,
        );
      },
    );
    return this.#watch;
  }
}

/**
 * A named live channel of a space, from {@link Space.channel} or {@link LoroDocument.channel},
 * whose messages and values are JSON of `T`. What it carries is never stored: other members
 * receive it only while they are connected through an always-on peer that relays the channel, one
 * whose `ephemeral` extension is on. No call reports a peer that does not: nothing then arrives.
 *
 * Messages are fire and forget: they may be lost and arrive in any order. Values are one per
 * device, the latest kept: a device that connects later receives them.
 *
 * A value belongs to the device, not to the handle: it stays set, and is sent again every 15
 * seconds, after the handle is freed, until {@link Channel.clear}. Clear a value when what it
 * belongs to closes, as a document's cursor when the document does.
 *
 * Limits: a message's or value's JSON holds at most 16,384 bytes; a device keeps at most 31 values
 * in a space, over every channel of it, each name and stream being one; at most 30 frames a second
 * leave for one value; another device's value not heard for 75 seconds is not shown.
 *
 * ```ts
 * const cursors = board.channel<{ x: number; y: number }>("cursor");
 * canvas.onpointermove = (e) => void cursors.set({ x: e.offsetX, y: e.offsetY });
 * ```
 */
export class Channel<T> extends ChannelBase<T> {
  readonly #options: ChannelOptions<T>;

  private constructor(value: raw.Channel, options: ChannelOptions<T>) {
    super(value, "Channel", readerOf(options.parse), ownJson, json);
    this.#options = options;
  }

  /** @internal */
  static wrap<T>(value: raw.Channel, options: ChannelOptions<T> = {}): Channel<T> {
    return new Channel(value, options);
  }

  /**
   * The same name, narrowed to one stream: a document, records or blobs. A narrowed channel and
   * the unnarrowed one do not see each other's messages or values, nor do two streams'. Its count
   * of what it skipped starts at 0.
   */
  scoped(stream: StreamId): Channel<T> {
    return new Channel(
      call(() => this.raw().scoped(stream)),
      this.#options,
    );
  }

  /**
   * How many messages and values this handle skipped because their data was not JSON, or its
   * parser refused it; a value read again counts once. For debugging.
   */
  invalidCount(): number {
    return this.skipped.count;
  }
}

/**
 * A named live channel of a space over bytes, for data that is not JSON, from
 * {@link Space.rawChannel}: {@link Channel}'s calls with `Uint8Array` in and out. Empty data is
 * how a value is cleared, so `set` refuses it with `invalid_input`: call `clear`.
 * `space.rawChannel("app")` and {@link Space.ephemeral} carry the same messages.
 */
export class RawChannel extends ChannelBase<Uint8Array> {
  private constructor(value: raw.Channel) {
    const same = (data: Uint8Array) => data;
    super(value, "RawChannel", async (data) => data, same, same);
  }

  /** @internal */
  static wrap(value: raw.Channel): RawChannel {
    return new RawChannel(value);
  }

  /** {@link Channel.scoped}. */
  scoped(stream: StreamId): RawChannel {
    return new RawChannel(call(() => this.raw().scoped(stream)));
  }
}

/**
 * Who is here in a space, or in one of its documents, from {@link Space.presence} or
 * {@link LoroDocument.presence}: the live channel named `presence`, where each device that entered
 * keeps a value of `T`, as JSON.
 *
 * - {@link Presence.enter} says this device is here, with a value; called again, the new value
 *   takes the place of the old.
 * - {@link Presence.leave} says it is here no more; other devices drop it at once.
 * - {@link Presence.list} and {@link Presence.watch} give the other devices that are here, never
 *   this one: {@link Presence.me} gives this device's own entry, to put beside them, and
 *   {@link Presence.mine} its value alone.
 *
 * An entry is a device, not a person: to show each person once, group the entries by
 * `entry.from.person ?? entry.from.device`.
 *
 * Entering belongs to the device, not to the handle: it lasts, and is sent again every 15 seconds,
 * after the handle is freed, until {@link Presence.leave}, and across a lost connection that the
 * device opens again. It does not last across a reload: the application enters again.
 *
 * Another device drops this one when it leaves, when its membership ends, when the connection that
 * carried it is lost, and when nothing of it has been heard for 75 seconds. A browser reaches the
 * others only through an always-on peer whose `ephemeral` extension is on; no call reports one
 * that is off, and the lists then stay empty.
 *
 * ```ts
 * const here = note.presence<{ name: string }>();
 * await here.enter({ name: "Ada" });
 * const store = here.watch();
 * store.subscribe(() => showAvatars(store.get().value ?? []));
 * ```
 */
export class Presence<T> {
  readonly #channel: Channel<T>;

  private constructor(channel: Channel<T>) {
    this.#channel = channel;
  }

  /** @internal */
  static wrap<T>(channel: Channel<T>): Presence<T> {
    return new Presence(channel);
  }

  /**
   * Presence narrowed to one stream: a document, records or blobs. A device that entered the
   * narrowed presence is not here in the space's, nor the reverse, nor in another stream's.
   */
  scoped(stream: StreamId): Presence<T> {
    return new Presence(this.#channel.scoped(stream));
  }

  /**
   * Says this device is here, with `value`. Called again, the new value takes the place of the
   * old. The value is kept first and sent as soon as it can be, so it is safe to call while
   * offline. Rejects as {@link Channel.set} does.
   */
  enter(value: T): Promise<void> {
    return this.#channel.set(value);
  }

  /** Says this device is here no more. Other devices drop it at once. */
  leave(): Promise<void> {
    return this.#channel.clear();
  }

  /** This device's own value, while it is entered. */
  mine(): T | undefined {
    return this.#channel.mine();
  }

  /**
   * This device's own entry, while it is entered: its value, with the device, its person and its
   * level as this device sees them, and an age of 0. It is what {@link Presence.list} leaves out,
   * in the same shape, for a list that shows this device too. No frame carries it: it is there as
   * soon as {@link Presence.enter} resolves, connected or not.
   */
  me(): Promise<ChannelValue<T> | undefined> {
    return this.#channel.own();
  }

  /**
   * The other devices that are here now, in device ID order: never this one. A device that has
   * just connected receives the others within a round trip, and lists fewer until then.
   */
  list(): Promise<ChannelValue<T>[]> {
    return this.#channel.values();
  }

  /**
   * {@link Presence.list} as a store, read again after each change to it: a device that comes or
   * goes, or a new value. This device's own `enter` and `leave` are no change to it: draw this
   * device's entry again after them. The same handle gives the same store, and each call of
   * `presence()` makes a new handle: keep the handle.
   */
  watch(): Observable<ChannelValue<T>[]> {
    return this.#channel.watch();
  }

  /**
   * How many values this handle skipped because their data was not JSON of `T`, or its parser
   * refused it, as when another application uses the name `presence` for another type. For
   * debugging.
   */
  invalidCount(): number {
    return this.#channel.invalidCount();
  }

  /** Whether this object was freed, so that it can no longer be used. */
  get isDisposed(): boolean {
    return this.#channel.isDisposed;
  }

  /** Releases the value in WebAssembly memory. Idempotent. It does not leave. */
  free(): void {
    this.#channel.free();
  }

  /** Frees it. */
  [disposeSymbol](): void {
    this.free();
  }
}
