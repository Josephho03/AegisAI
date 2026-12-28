import { cleanup, screen } from "@testing-library/react";
import { afterEach, expect, test } from "vitest";
import { server, show } from "./helpers";
import { Recording, START, type Tape } from "../demo/server";
import Overview from "../src/pages/Overview";

const files = import.meta.glob<string>("../demo/recording/*.json", { query: "?raw", import: "default", eager: true });
afterEach(cleanup);

/** The real answers from before the attack, and from after every repair of LAB-01. */
async function headline(run: string, node: number) {
  const r = new Recording((name) => Promise.resolve(JSON.parse(files[`../demo/recording/${name}.json`]!) as Tape), { ...START, run, node });
  await r.ready();
  server({ "GET /overview": r.read("/overview?range=24h").body, "GET /assets": r.read("/assets?size=24").body });
  show(<Overview />);
  return screen.findByText(/All quiet|Every incident is closed|incident needs|out of place/);
}

test("the overview says why something still differs after a repair", async () => {
  expect((await headline("", 0)).textContent).toBe("All quiet. Everything is as approved.");
  cleanup();
  expect((await headline("LAB-01", 0)).textContent).toBe("1 incident needs you.");
  cleanup();
  await headline("LAB-01", 3);
  expect(await screen.findByText("Every incident is closed. One account stays suspended.")).toBeTruthy();
  expect(screen.getByText(/A repair suspended it on purpose/)).toBeTruthy();
});
