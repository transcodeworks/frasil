/**
 * The types of what a space tells of its pending checkpoints, and of the features its devices
 * state: checked by the type check, and run as tests that pass once it compiles.
 */
import { describe, expectTypeOf, it } from "vitest";
import type {
  CheckpointStatus,
  DeviceFeatures,
  Level,
  MemberId,
  PendingCheckpoint,
  Space,
} from "../../src/index.js";

describe("a pending checkpoint", () => {
  it("names the features its record uses and who has not stated them", () => {
    expectTypeOf<CheckpointStatus["pending"]>().toEqualTypeOf<PendingCheckpoint[]>();
    expectTypeOf<PendingCheckpoint["uses"]>().toEqualTypeOf<number[]>();
    expectTypeOf<PendingCheckpoint["notStated"]>().toEqualTypeOf<MemberId[]>();
    expectTypeOf<PendingCheckpoint["slotsLeftOut"]>().toEqualTypeOf<MemberId[]>();
  });
});

describe("a device's stated features", () => {
  it("are null when the device holds no statement of it", () => {
    expectTypeOf<Space["deviceFeatures"]>().returns.toEqualTypeOf<Promise<DeviceFeatures[]>>();
    expectTypeOf<DeviceFeatures["device"]>().toEqualTypeOf<MemberId>();
    expectTypeOf<DeviceFeatures["level"]>().toEqualTypeOf<Level>();
    expectTypeOf<DeviceFeatures["stated"]>().toEqualTypeOf<number[] | null>();
    expectTypeOf<DeviceFeatures["missing"]>().toEqualTypeOf<number[]>();
  });
});
