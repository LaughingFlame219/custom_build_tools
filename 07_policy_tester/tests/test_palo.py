"""Palo Alto: NAT / 仮想ルーター(TOML) / 大量ポリシー / vsys / XMLとset形式の一致 のテスト"""
import csv, io, os, random, sys, time, unittest
HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.join(HERE, "..")
sys.path.insert(0, ROOT)
import fg2scenario as fg
import palo2scenario as palo
import scenario_gen as sg
from tgen import engine

def D(n):
    with open(os.path.join(HERE, "data", n), encoding="utf-8") as f:
        return f.read()


def rows_of(v):
    return list(csv.DictReader(io.StringIO(v["csv"])))


class Nat(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.r_set = sg.run(D("palo_nat.set"), {}, "auto")["vdoms"][0]
        cls.r_xml = sg.run(D("palo_nat.xml"), {}, "auto")["vdoms"][0]

    def test_xml_and_set_give_same_result(self):
        self.assertEqual(self.r_set["csv"], self.r_xml["csv"])
        self.assertEqual(self.r_set["vrouter_toml"], self.r_xml["vrouter_toml"])

    def find(self, **kw):
        for x in rows_of(self.r_set):
            if all(x[k] == v for k, v in kw.items()):
                return x
        self.fail(f"該当する行がない: {kw}")

    def test_interface_address_snat(self):
        x = self.find(**{"src-ip": "10.0.0.1", "dst-port": "80"})
        self.assertEqual(x["src-nat-ip(option)"], "203.0.113.2")      # ethernet1/3のIP
        self.assertEqual(x["dst-nat-ip(option)"], "")

    def test_dnat_ip_and_port(self):
        x = self.find(**{"dst-ip": "203.0.113.50"})
        self.assertEqual((x["dst-nat-ip(option)"], x["dst-nat-port (option)"], x["dst-port"]), ("172.16.0.10", "8443", "443"))
        self.assertEqual(x["src-nat-ip(option)"], "")

    def test_static_nat_bidirectional_reverse(self):
        x = self.find(**{"dst-ip": "203.0.113.60"})
        self.assertEqual(x["dst-nat-ip(option)"], "10.0.0.10")

    def test_dynamic_pool_uses_first_address(self):
        x = self.find(**{"src-ip": "192.168.100.1"})
        self.assertEqual(x["src-nat-ip(option)"], "203.0.113.100")

    def test_vrouter_toml(self):
        t = self.r_set["vrouter_toml"]
        c = engine.load_config_text(t)
        self.assertEqual(engine.validate_conf(c)[0], [])
        names = [v["name"] for v in c["vRouters"]]
        self.assertEqual(names, ["trust", "untrust", "dmz", "guest"])     # ゾーン名
        vl = [i for i in c["interfaces"] if i["type"] == "vlan"]
        self.assertEqual([(i["name"], i["vlan_id"], i["ipaddress"]) for i in vl], [("ethernet1/4.100", "100", "192.168.100.2/24")])
        gw = {v["name"]: v["routes"]["external"][0]["next_hop"] for v in c["vRouters"]}
        self.assertEqual(gw["trust"], "10.0.0.1")
        self.assertEqual(gw["guest"], "192.168.100.1")
        # 宛先NATの変換前アドレス(VIP)はdmzのinternalに書かない。実宛先はdmzのネットワーク内
        dmz = next(v for v in c["vRouters"] if v["name"] == "dmz")
        self.assertNotIn("203.0.113.50/32", [x["destination"] for x in dmz["routes"].get("internal", [])])

    def test_no_nat_match_means_no_translation(self):
        # srv1(10.0.0.10)以外の trust 送信元は srv1-static にマッチせず lan-out になる
        x = self.find(**{"src-ip": "10.0.0.254"})
        self.assertEqual(x["src-nat-ip(option)"], "203.0.113.2")


class Edl(unittest.TestCase):
    """EDL(dynamic block list) / 動的グループ / プロファイル / アプリ・サービス / NAT が混在した実運用風コンフィグ"""

    def test_xml_and_set_do_not_fail(self):
        for name in ("palo_edl.xml", "palo_edl.set"):
            r = sg.run(D(name), {}, "auto")
            self.assertEqual(r["vendor"], "palo", name)
            v = r["vdoms"][0]
            self.assertGreater(v["count"], 0, name)
            self.assertTrue(v["vrouter_toml"], name)

    def test_edl_rule_is_reported_not_silently_dropped(self):
        v = sg.run(D("palo_edl.xml"), {}, "auto")["vdoms"][0]
        skipped = dict((a, b) for a, b in v["skipped"])
        self.assertIn("r-edl-src", skipped)
        self.assertIn("EDL", skipped["r-edl-src"])
        self.assertTrue(any("EDL" in w[0] for w in v["warnings"]))

    def test_edl_map_resolves_contents(self):
        opts = {"edl_map": "block-edl=198.18.0.0/24,198.18.5.5\ndbl-edl = 198.19.0.1-198.19.0.3"}
        v = sg.run(D("palo_edl.xml"), opts, "auto")["vdoms"][0]
        rows = rows_of(v)
        src = {x["src-ip"] for x in rows if "policy: r-edl-src" in x["description"]}
        self.assertIn("198.18.5.5", src)
        dst = {x["dst-ip"] for x in rows if "policy: r-edl-dst" in x["description"]}
        self.assertIn("198.19.0.3", dst)
        self.assertNotIn("r-edl-src", dict(v["skipped"]))
        # 指定したEDLの警告は消える
        self.assertFalse(any("'block-edl'" in w[0] for w in v["warnings"]))

    def test_static_nat_with_unresolvable_address_does_not_crash(self):
        # static-ip の変換後アドレスがEDL(IPが決まらない) + bi-directional (以前は例外)
        x = D("palo_edl.xml")
        r = sg.run(x, {}, "palo")
        self.assertGreater(r["vdoms"][0]["count"], 0)

    def test_nat_entry_without_name(self):
        x = D("palo_edl.xml").replace('<entry name="n-snat">', "<entry>")
        v = sg.run(x, {}, "palo")["vdoms"][0]
        self.assertTrue(any("名前なし" in r["description"] for r in rows_of(v)))

    def test_bom_and_error_messages(self):
        r = sg.run("\ufeff" + D("palo_edl.xml"), {}, "auto")
        self.assertEqual(r["vendor"], "palo")
        with self.assertRaises(ValueError) as c:
            sg.run("<config><devices", {}, "auto")
        self.assertIn("XML", str(c.exception))
        with self.assertRaises(ValueError) as c:
            sg.run("rulebase {\n security {\n rules {\n } } }", {}, "auto")
        self.assertIn("階層形式", str(c.exception))

    def test_set_without_security_rules_is_detected(self):
        self.assertEqual(sg.detect_vendor("set rulebase nat rules a from trust\n"), "palo")
        self.assertEqual(sg.detect_vendor("set address a ip-netmask 1.1.1.1\n"), "palo")

    def test_fuzzed_configs_never_raise(self):
        """EDL/NAT/アプリ/サービスをランダムに組み合わせても、生成が例外で止まらない"""
        import xml.etree.ElementTree as ET
        rnd = random.Random(7)
        base = D("palo_edl.xml")
        texts = ["", "x", "10.0.0.1-", "999.9.9.9", "block-edl", "any", "65536", "tcp/80"]
        for _ in range(150):
            root = ET.fromstring(base)
            els = list(root.iter())
            for _ in range(rnd.randint(1, 6)):
                e = rnd.choice(els)
                k = rnd.random()
                if k < .3 and len(e):
                    e.remove(rnd.choice(list(e)))
                elif k < .6:
                    e.text = rnd.choice(texts)
                elif k < .8:
                    e.attrib.pop("name", None)
                else:
                    e.tag = rnd.choice(["member", "entry", "source", "x"])
            sg.run(ET.tostring(root, encoding="unicode"), {}, "palo")


class Fast(unittest.TestCase):
    """高速化 (Row/CSV直書き・オプション出力) が出力を変えていないこと"""

    def test_detail_and_zip_are_optional_and_csv_unchanged(self):
        t = D("palo_nat.xml")
        full = sg.run(t, {}, "auto")
        lite = sg.run(t, {}, "auto", detail=False, make_zip=False)
        self.assertEqual(full["vdoms"][0]["csv"], lite["vdoms"][0]["csv"])
        self.assertEqual(lite["zip_b64"], "")
        self.assertEqual(lite["vdoms"][0]["detail_csv"], "")
        d = list(csv.DictReader(io.StringIO(full["vdoms"][0]["detail_csv"])))
        n = list(csv.DictReader(io.StringIO(full["vdoms"][0]["csv"])))
        self.assertEqual(len(d), len(n))
        self.assertTrue(d[0]["scenario_name"].startswith("policy"))
        self.assertEqual(d[0]["policy_id"], "out-web")

    def test_row_dict_view(self):
        args = sg.make_args({})
        rs = palo.PaloResolver(D("palo_nat.xml"), args)
        rows = fg.generate(rs, rs.build_policies(), args)
        r = rows[0]
        self.assertEqual(list(r["nw"].keys()), fg.NW_COLUMNS)
        self.assertEqual(list(r["detail"].keys()), fg.DETAIL_COLUMNS)

    def test_bitmatcher_chosen_for_many_shared_addresses(self):
        # 同じアドレスを何千ものポリシーが参照しても、BitMatcher を使う (出現数ではなく境目の数で見積もる)
        a = fg.Addr("range", "a", 1, 10)
        svc = fg.Svc("s", "tcp", 80, 80, [("tcp", 80, "http", True)])
        pols = [fg.Policy(pid=str(i), name=str(i), action="accept", srcintf=["any"], dstintf=["any"],
                          src=[a] * 30, dst=[a] * 30, svc=[svc] * 5) for i in range(3000)]
        self.assertIsInstance(fg.BitMatcher.create(pols, False), fg.BitMatcher)


class Scale(unittest.TestCase):
    @staticmethod
    def big(n, seed=3):
        """グループを多用した大量ポリシーのコンフィグ (set形式)"""
        R = random.Random(seed)
        o = ["set network interface ethernet ethernet1/1 layer3 ip 10.0.0.1/16",
             "set network interface ethernet ethernet1/2 layer3 ip 172.16.0.1/16",
             "set zone a network layer3 ethernet1/1", "set zone b network layer3 ethernet1/2"]
        for i in range(400):
            o.append(f"set address h{i} ip-netmask 10.0.{i // 200}.{i % 200 + 1}/32")
        for i in range(40):
            o.append(f"set address-group g{i} static [ {' '.join('h%d' % R.randrange(400) for _ in range(30))} ]")
        for i in range(n):
            b = f"set rulebase security rules r{i} "
            o += [b + "from a", b + "to b", b + f"source g{R.randrange(40)}", b + f"destination g{R.randrange(40)}",
                  b + "application any", b + "service any", b + "action allow"]
        return "\n".join(o)

    def test_many_policies_are_thinned_and_fast(self):
        text = self.big(1500)
        t = time.time()
        r = sg.run(text, {}, "palo")["vdoms"][0]
        dt = time.time() - t
        self.assertLess(dt, 60)                                        # 以前は全組合せ展開で数百万行・メモリ不足
        self.assertLess(r["count"], 1500 * 100)
        self.assertTrue(any("間引" in w[0] for w in r["warnings"]))
        self.assertTrue(r["vrouter_toml"])

    def test_max_combo_zero_keeps_full_product(self):
        text = self.big(3)
        full = sg.run(text, {"max_combo": 0}, "palo")["vdoms"][0]["count"]
        thin = sg.run(text, {"max_combo": 100}, "palo")["vdoms"][0]["count"]
        self.assertGreater(full, thin)

    def test_every_value_still_covered_when_thinned(self):
        text = self.big(1, seed=9)
        cfg = palo.parse(text)
        rs = palo.PaloResolver(text, sg.make_args({"max_combo": 100}), None, cfg)
        pol = rs.build_policies()
        rows = fg.generate(rs, pol, rs.args)
        got_src = {r["nw"]["src-ip"] for r in rows}
        want_src = {fg.ip2s(a.lo) for a in pol[0].src}
        self.assertTrue(want_src <= got_src)

    def test_bitmatcher_equals_fastmatcher(self):
        text = self.big(300, seed=5)
        rs = palo.PaloResolver(text, sg.make_args({}))
        pols = rs.build_policies()
        for d in (False, True):
            a, b = fg.FastMatcher(pols, d), fg.BitMatcher.create(pols, d)
            R = random.Random(1)
            for _ in range(3000):
                q = (R.choice(["a", "b", "any", "zz"]), R.choice(["a", "b", "any"]),
                     "10.0.%d.%d" % (R.randrange(2), R.randrange(1, 255)), "10.0.%d.%d" % (R.randrange(2), R.randrange(1, 255)),
                     R.choice(["tcp", "udp", "icmp"]), R.choice([0, 80, 443, 5000]))
                self.assertIs(a.first(*q), b.first(*q))


class Vsys(unittest.TestCase):
    def test_vsys_split_like_vdom(self):
        r = sg.run(D("palo_vsys.xml"), {}, "auto")
        self.assertTrue(r["multi"])
        self.assertEqual([v["name"] for v in r["vdoms"]], ["vsys1", "vsys2"])
        for v, ip in zip(r["vdoms"], ("10.1.0.10", "10.3.0.10")):
            self.assertEqual({x["src-ip"] for x in rows_of(v)}, {ip})
            self.assertIn("vsys", rows_of(v)[0]["description"])
            c = engine.load_config_text(v["vrouter_toml"])
            self.assertEqual(len(c["vRouters"]), 2)


class Misc(unittest.TestCase):
    def test_edl_and_bad_range_warn(self):
        t = ("set address bad ip-range 10.0.0.9-10.0.0.1\nset external-list edl1 type ip url http://x\n"
             "set rulebase security rules r from a\nset rulebase security rules r to b\n"
             "set rulebase security rules r source [ bad edl1 ]\nset rulebase security rules r destination any\n"
             "set rulebase security rules r application any\nset rulebase security rules r service any\n"
             "set rulebase security rules r action allow\n")
        w = [x[0] for x in sg.run(t, {}, "palo")["vdoms"][0]["warnings"]]
        self.assertTrue(any("開始が終了より大きい" in x for x in w))
        self.assertTrue(any("EDL" in x for x in w))


if __name__ == "__main__":
    unittest.main(verbosity=2)
