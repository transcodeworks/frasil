/**
 * A `FrasilError`'s advice, and `isFrasilError`: a program tells a Frasil failure, and its code,
 * without reading the message.
 */
import { describe, expect, it } from "vitest";
import { FrasilError, isFrasilError } from "../../src/errors.js";

describe("a FrasilError the package raises itself", () => {
  it("says what to do about a store with no room", () => {
    const full = new FrasilError("store_full", "The store could not commit.");
    expect(full.whatToDo).toContain("make room");
    expect(new FrasilError("store", "The store could not commit.").whatToDo).not.toBe(
      full.whatToDo,
    );
  });
});

describe("isFrasilError", () => {
  it("tells a FrasilError, and its code", () => {
    const error = new FrasilError("quota_exceeded", "refused: QuotaExceeded", {
      class: "QuotaExceeded",
    });
    expect(isFrasilError(error)).toBe(true);
    expect(isFrasilError(error, "quota_exceeded")).toBe(true);
    expect(isFrasilError(error, "store")).toBe(false);
  });

  it("takes a FrasilError of another copy of the package", () => {
    const other = Object.assign(new Error("the connection failed: refused"), {
      name: "FrasilError",
      code: "connection",
    });
    expect(other instanceof FrasilError).toBe(false);
    expect(isFrasilError(other, "connection")).toBe(true);
  });

  it("refuses anything else", () => {
    expect(isFrasilError(new Error("connection"))).toBe(false);
    expect(isFrasilError(Object.assign(new Error("x"), { name: "FrasilError" }))).toBe(false);
    expect(isFrasilError({ name: "FrasilError", code: "store", message: "x" })).toBe(false);
    expect(isFrasilError(undefined)).toBe(false);
    expect(isFrasilError("store", "store")).toBe(false);
  });
});
