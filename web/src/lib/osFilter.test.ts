import { test } from "node:test";
import assert from "node:assert/strict";
import { familyChoices, matchesOS, releaseChoices, releaseOf } from "./osFilter.ts";

const s = (os_family: string, os_id: string, os_version: string, os_name: string) => ({ os_family, os_id, os_version, os_name });
const fleet = [
  s("linux", "ubuntu", "24.04", "Ubuntu 24.04 LTS"),
  s("linux", "ubuntu", "22.04", "Ubuntu 22.04 LTS"),
  s("linux", "debian", "12", "Debian GNU/Linux 12"),
  s("linux", "rhel", "9.3", "Red Hat Enterprise Linux 9.3"),
  s("windows", "", "10.0.20348", "Windows Server 2022 Standard"),
  s("windows", "", "", "Windows Server 2012 R2 Datacenter"),
  s("windows", "", "", "Windows 11 Pro"),
  s("", "", "", ""),
];

test("releases", () => {
  assert.deepEqual(fleet.map(releaseOf), [
    "24.04 (noble)", "22.04 (jammy)", "12 (bookworm)", "9",
    "Windows Server 2022", "Windows Server 2012 R2", "Windows 11", "",
  ]);
});

test("family choices only list present distros", () => {
  assert.deepEqual(familyChoices(fleet).map((c) => c.value), ["linux", "debian", "rhel", "ubuntu", "windows"]);
});

test("release choices and matching", () => {
  assert.deepEqual(releaseChoices(fleet, "ubuntu"), ["24.04 (noble)", "22.04 (jammy)"]);
  assert.equal(releaseChoices(fleet, "windows").length, 3);
  assert.equal(fleet.filter((x) => matchesOS(x, "linux", "")).length, 4);
  assert.equal(fleet.filter((x) => matchesOS(x, "ubuntu", "22.04 (jammy)")).length, 1);
});
