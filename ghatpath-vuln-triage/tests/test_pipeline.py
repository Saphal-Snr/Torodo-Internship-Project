import csv
import json
import tempfile
import unittest
from datetime import date
from pathlib import Path

import _paths  # noqa: F401
from vulntriage.cvss import base_score
from vulntriage.feeds import alias_groups, load_sec
from vulntriage.pipeline import (
    exploitation,
    is_affected,
    priority,
    ticket_decision,
    upgrade_target,
    vex_decision,
)
from vulntriage.sbom import load_components
from vulntriage.versions import compare, is_prerelease, normalise_name


def adv(package="kel-log", ecosystem="jsreg", ranges=None, versions_list=None, aliases=None):
    return {
        "id": "OPA-2026-0001",
        "ecosystem": ecosystem,
        "package": package,
        "aliases": aliases or [],
        "ranges": ranges or [],
        "versions": versions_list or [],
        "vector": None,
        "withdrawn": False,
    }


class Ranges(unittest.TestCase):
    def test_fixed_version_is_not_affected(self):
        a = adv(ranges=[{"introduced": "0", "fixed": "2.0.0", "last_affected": None}])
        self.assertTrue(is_affected(a, "jsreg", "kel-log", "1.9.9"))
        self.assertFalse(is_affected(a, "jsreg", "kel-log", "2.0.0"))

    def test_last_affected_is_inclusive(self):
        a = adv(ranges=[{"introduced": "1.0.0", "fixed": None, "last_affected": "1.5.2"}])
        self.assertTrue(is_affected(a, "jsreg", "kel-log", "1.5.2"))
        self.assertFalse(is_affected(a, "jsreg", "kel-log", "1.5.3"))
        self.assertFalse(is_affected(a, "jsreg", "kel-log", "0.9.9"))

    def test_open_ended_range(self):
        a = adv(ranges=[{"introduced": "1.2.0", "fixed": None, "last_affected": None}])
        self.assertTrue(is_affected(a, "jsreg", "kel-log", "99.0.0"))

    def test_explicit_versions_and_name_matching(self):
        a = adv(ranges=[{"introduced": "5.0.0", "fixed": "6.0.0", "last_affected": None}],
                versions_list=["4.0.1"])
        self.assertTrue(is_affected(a, "jsreg", "kel-log", "4.0.1"))
        self.assertFalse(is_affected(a, "jsreg", "other-log", "4.0.1"))
        self.assertFalse(is_affected(a, "pyreg", "kel-log", "4.0.1"))

    def test_pyreg_range_uses_trailing_zero_equality(self):
        a = adv(ecosystem="pyreg", package="rin-socket-utils",
                ranges=[{"introduced": "0", "fixed": "2.0.0", "last_affected": None}])
        self.assertFalse(is_affected(a, "pyreg", "Rin_Socket.Utils", "2.0"))
        self.assertTrue(is_affected(a, "pyreg", "rin-socket-utils", "1.10"))


class FeedsAndAliases(unittest.TestCase):
    def test_alias_chain_and_primary_choice(self):
        records = [
            {"id": "SEC-2026-002", "aliases": ["OPA-2026-0010"]},
            {"id": "OPA-2026-0009", "aliases": ["SEC-2026-002"]},
            {"id": "SEC-2026-001", "aliases": []},
        ]
        groups = alias_groups(records)
        self.assertEqual(groups["OPA-2026-0009"], ["OPA-2026-0009", "OPA-2026-0010", "SEC-2026-002"])
        self.assertEqual(groups["SEC-2026-001"], ["SEC-2026-001"])

    def test_load_sec_merges_rows(self):
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "sec.csv"
            with open(path, "w", newline="", encoding="utf-8") as f:
                w = csv.writer(f)
                w.writerow(["bulletin_id", "aliases", "ecosystem", "package", "introduced", "fixed",
                            "last_affected", "cvss_vector", "published", "status", "title"])
                w.writerow(["SEC-2026-001", "OPA-2026-0001", "jsreg", "kel-log", "0", "", "",
                            "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "2026-01-01", "active", "x"])
                w.writerow(["SEC-2026-001", "", "jsreg", "kel-log", "2.0.0", "2.1.0", "",
                            "", "2026-01-01", "active", "x"])
            out = load_sec(path)
        self.assertEqual(len(out), 1)
        self.assertEqual(len(out[0]["ranges"]), 2)
        self.assertEqual(out[0]["aliases"], ["OPA-2026-0001"])
        self.assertIsNone(out[0]["ranges"][0]["fixed"])


class ExploitationAndVex(unittest.TestCase):
    def test_active_uses_any_group_id_and_plan_date_cutoff(self):
        exploited = [{"advisory_id": "SEC-2026-001", "date_added": "2026-12-01"}]
        self.assertEqual(exploitation(["OPA-2026-0001", "SEC-2026-001"], exploited, []), "active")
        exploited[0]["date_added"] = "2026-12-02"  # after the plan date: not yet active
        self.assertEqual(exploitation(["SEC-2026-001"], exploited, []), "none")

    def test_poc_fallback(self):
        maturity = [{"advisory_id": "OPA-2026-0001", "maturity": "poc"}]
        self.assertEqual(exploitation(["OPA-2026-0001"], [], maturity), "poc")

    def _stmt(self, status, vuln="SEC-2026-001", justification=None, version="1.0.0"):
        stmt = {
            "vulnerability": {"name": vuln},
            "products": [{"@id": "app:booking-web",
                          "subcomponents": [{"@id": f"pkg:jsreg/kel-log@{version}"}]}],
            "status": status,
        }
        if justification:
            stmt["justification"] = justification
        return stmt

    def test_vex_valid_not_affected_via_alias_id(self):
        stmt = self._stmt("not_affected", justification="component_not_present")
        got = vex_decision("booking-web", "jsreg", "kel-log", "1.0.0",
                           ["OPA-2026-0001", "SEC-2026-001"], [stmt])
        self.assertEqual(got, "not_affected")

    def test_vex_invalid_without_justification(self):
        stmt = self._stmt("not_affected")
        got = vex_decision("booking-web", "jsreg", "kel-log", "1.0.0", ["SEC-2026-001"], [stmt])
        self.assertEqual(got, "invalid")

    def test_vex_wrong_version_does_not_apply(self):
        stmt = self._stmt("not_affected", justification="component_not_present", version="9.9.9")
        got = vex_decision("booking-web", "jsreg", "kel-log", "1.0.0", ["SEC-2026-001"], [stmt])
        self.assertEqual(got, "none")

    def test_vex_under_investigation_and_affected(self):
        self.assertEqual(
            vex_decision("booking-web", "jsreg", "kel-log", "1.0.0", ["SEC-2026-001"],
                         [self._stmt("under_investigation")]),
            "under_investigation",
        )
        self.assertEqual(
            vex_decision("booking-web", "jsreg", "kel-log", "1.0.0", ["SEC-2026-001"],
                         [self._stmt("affected")]),
            "affected",
        )


class PriorityAndTickets(unittest.TestCase):
    def test_priority_table_first_match(self):
        self.assertEqual(priority("active", "internet", "low", "low"), 1)
        self.assertEqual(priority("active", "internal", "critical", "low"), 1)
        self.assertEqual(priority("active", "internal", "low", "low"), 2)
        self.assertEqual(priority("poc", "internet", "high", "low"), 2)
        self.assertEqual(priority("none", "partner", "critical", "low"), 2)
        self.assertEqual(priority("none", "internal", "high", "low"), 3)
        self.assertEqual(priority("poc", "internal", "low", "low"), 3)
        self.assertEqual(priority("none", "internal", "low", "low"), 4)

    def test_mission_critical_raise(self):
        self.assertEqual(priority("none", "internal", "high", "mission-critical"), 2)
        self.assertEqual(priority("none", "internal", "low", "mission-critical"), 3)
        self.assertEqual(priority("active", "internet", "low", "mission-critical"), 1)

    def test_ticket_decisions_and_dates(self):
        plan = date(2026, 12, 1)
        self.assertEqual(ticket_decision(None, plan), ("NEW", plan))
        self.assertEqual(
            ticket_decision({"status": "open", "opened_on": "2026-10-12"}, plan),
            ("EXISTING", date(2026, 10, 12)),
        )
        self.assertEqual(
            ticket_decision({"status": "fixed", "opened_on": "2026-08-03"}, plan),
            ("REOPEN", plan),
        )

    def test_exception_boundary_dates(self):
        plan = date(2026, 12, 1)
        active = {"status": "risk_accepted", "opened_on": "2026-09-14", "exception_until": "2026-12-01"}
        expired = {"status": "risk_accepted", "opened_on": "2026-09-14", "exception_until": "2026-11-30"}
        self.assertEqual(ticket_decision(active, plan), ("EXCEPTION_ACTIVE", date(2026, 9, 14)))
        self.assertEqual(ticket_decision(expired, plan), ("EXCEPTION_EXPIRED", plan))


class UpgradesBugsAndVersions(unittest.TestCase):
    def test_upgrade_target_skips_affected_and_prereleases(self):
        advisories = [adv(ranges=[{"introduced": "0", "fixed": "1.6.0", "last_affected": None}])]
        releases = ["1.4.0", "1.5.0-rc.1", "1.5.0", "1.6.0"]
        self.assertEqual(upgrade_target("jsreg", "kel-log", "1.4.0", releases, advisories), "1.6.0")

    def test_upgrade_target_none_when_nothing_safe(self):
        advisories = [adv(ranges=[{"introduced": "0", "fixed": None, "last_affected": None}])]
        self.assertIsNone(upgrade_target("jsreg", "kel-log", "1.4.0", ["1.5.0", "2.0.0"], advisories))

    def test_nested_sbom_components_are_loaded(self):
        # Regression test for the contractor bug in sbom.load_components: nested
        # components were silently dropped, so the count was below 315.
        doc = {
            "metadata": {"component": {"name": "demo-app"}},
            "components": [
                {"bom-ref": "a", "name": "outer", "version": "1.0.0", "purl": "pkg:jsreg/outer@1.0.0",
                 "components": [
                     {"bom-ref": "b", "name": "inner", "version": "2.0.0",
                      "purl": "pkg:jsreg/inner@2.0.0",
                      "components": [
                          {"bom-ref": "c", "name": "deep", "version": "3.0.0",
                           "purl": "pkg:jsreg/deep@3.0.0"}
                      ]},
                 ]},
            ],
        }
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "sbom.json"
            path.write_text(json.dumps(doc), encoding="utf-8")
            _, comps = load_components(path)
        self.assertEqual([c["name"] for c in comps], ["outer", "inner", "deep"])

    def test_cvss_hand_checked_vector(self):
        # AV:N/AC:H/PR:N/UI:N/S:C/C:H/I:H/A:H worked by hand from CVSS 3.1 §7.
        self.assertEqual(
            base_score("CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:C/C:H/I:H/A:H"), 9.0
        )

    def test_prerelease_and_pyreg_name_rules(self):
        self.assertTrue(is_prerelease("pyreg", "1.0a1"))
        self.assertTrue(is_prerelease("pyreg", "1.0.dev2"))
        self.assertFalse(is_prerelease("pyreg", "1.0.post1"))
        self.assertTrue(is_prerelease("osdeb", "1.0~rc1-1"))
        self.assertFalse(is_prerelease("osdeb", "1:1.0-1"))
        self.assertEqual(normalise_name("pyreg", "Rin_Socket.Utils"), "rin-socket-utils")

    def test_version_spot_checks(self):
        self.assertEqual(compare("jsreg", "1.10.0", "1.9.3"), 1)
        self.assertEqual(compare("jsreg", "3.0.0-beta.10", "3.0.0-beta.9"), 1)
        self.assertEqual(compare("osdeb", "1:2.4.1-3", "2.6.0-1"), 1)
        self.assertEqual(compare("pyreg", "1.4.post1.dev2", "1.4.post1"), -1)


@unittest.skipIf(_paths.KIT is None, "kit data not found")
class KitIntegration(unittest.TestCase):
    def test_kit_component_count_is_315(self):
        from vulntriage.pipeline import _unique_components, _read_csv

        assets = _read_csv(_paths.KIT / "assets.csv")
        components, unversioned = _unique_components(_paths.KIT, assets)
        self.assertEqual(len(components), 315)
        self.assertEqual(unversioned, ["booking-web:pol-cache", "ops-dashboard:mor-uuid"])


if __name__ == "__main__":
    unittest.main()
