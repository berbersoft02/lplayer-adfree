"""Unit tests for SmaliTransformer."""

import sys
from pathlib import Path

# Ensure repository root is on sys.path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import unittest

from patch_engine.scanner import SmaliScanner
from patch_engine.transformer import SmaliTransformer
from patch_engine.models import PatchRule, PatchStrategy, Severity


class TestSmaliTransformer(unittest.TestCase):
    """Tests for Smali bytecode transformations and diff generation."""

    def setUp(self):
        self.fixtures_dir = Path(__file__).parent / "fixtures"
        self.scanner = SmaliScanner()
        self.transformer = SmaliTransformer(self.scanner.rules)

    def test_stub_gma_initialize_method(self):
        file_path = self.fixtures_dir / "MobileAdsInitializer.smali"
        content = file_path.read_text(encoding="utf-8")

        new_content, results = self.transformer.transform_content(content, file_path)

        self.assertTrue(len(results) > 0)
        self.assertEqual(results[0].rule_id, "GMA-001")
        self.assertIn("return-void", new_content)
        self.assertNotIn("invoke-static {p0, v0}, Lcom/google/android/gms/ads/MobileAds;->initialize", new_content)

        # Idempotency check: running again shouldn't produce additional modifications
        second_content, second_results = self.transformer.transform_content(new_content, file_path)
        self.assertEqual(len(second_results), 0)
        self.assertEqual(new_content, second_content)

    def test_neutralize_exit_calls(self):
        file_path = self.fixtures_dir / "ProcessTerminator.smali"
        content = file_path.read_text(encoding="utf-8")

        new_content, results = self.transformer.transform_content(content, file_path)

        self.assertTrue(len(results) > 0)
        self.assertEqual(results[0].rule_id, "PAIRIP-002")
        self.assertIn("# [PATCHED: neutralized] invoke-static {v0}, Landroid/os/Process;->killProcess(I)V", new_content)
        uncommented_lines = [l.strip() for l in new_content.splitlines() if not l.strip().startswith("#")]
        self.assertNotIn("invoke-static {v0}, Landroid/os/Process;->killProcess(I)V", uncommented_lines)

    def test_stub_pairip_integrity_check(self):
        file_path = self.fixtures_dir / "PairIPVerification.smali"
        content = file_path.read_text(encoding="utf-8")

        new_content, results = self.transformer.transform_content(content, file_path)

        # Should match PAIRIP-001 (stub return bool true) and/or PAIRIP-002 (exit call)
        self.assertTrue(any(r.rule_id == "PAIRIP-001" for r in results))
        self.assertIn("const/4 v0, 0x1", new_content)
        self.assertIn("return v0", new_content)

    def test_stub_return_null_and_return_type_guard_and_newline_preservation(self):
        rules = [
            PatchRule(
                rule_id="NULL-GETTER",
                name="Stub object getter",
                description="",
                category="adware",
                severity=Severity.HIGH,
                target_class_pattern=".*BannerLoader.*",
                target_method="createAdRequest",
                strategy=PatchStrategy.STUB_RETURN_NULL,
            ),
            PatchRule(
                rule_id="VOID-GUARD",
                name="Should not stub boolean method with return-void",
                description="",
                category="adware",
                severity=Severity.HIGH,
                target_class_pattern=".*BannerLoader.*",
                target_method="isReady",
                strategy=PatchStrategy.STUB_RETURN_VOID,
            ),
            PatchRule(
                rule_id="COMMENT-LINE",
                name="Comment invocation",
                description="",
                category="telemetry",
                severity=Severity.LOW,
                target_class_pattern=".*BannerLoader.*",
                target_signature=r"Lcom/analytics/Tracker;->ping\(\)V",
                strategy=PatchStrategy.COMMENT_INVOCATION,
            ),
        ]
        transformer = SmaliTransformer(rules)
        source = (
            ".class public Lcom/lplayer/ads/BannerLoader;\n"
            ".super Ljava/lang/Object;\n\n"
            ".method public static createAdRequest()Ljava/lang/Object;\n"
            "    .locals 1\n"
            "    invoke-static {}, Lcom/analytics/Tracker;->ping()V\n"
            "    new-instance v0, Ljava/lang/Object;\n"
            "    return-object v0\n"
            ".end method\n\n"
            ".method public static isReady()Z\n"
            "    .locals 1\n"
            "    const/4 v0, 0x1\n"
            "    return v0\n"
            ".end method\n"
        )
        transformed, results = transformer.transform_content(
            source, Path("BannerLoader.smali")
        )
        rule_ids = {r.rule_id for r in results}
        self.assertIn("NULL-GETTER", rule_ids)
        self.assertNotIn("VOID-GUARD", rule_ids)
        self.assertIn("return-object v0", transformed)
        self.assertIn("const/4 v0, 0x0", transformed)
        self.assertTrue(transformed.endswith("\n"))

        # Second pass should be idempotent
        second, second_results = transformer.transform_content(
            transformed, Path("BannerLoader.smali")
        )
        self.assertEqual(second_results, [])
        self.assertEqual(second, transformed)

    def test_comment_invocation_strategy(self):
        rule = PatchRule(
            rule_id="TRACK-001",
            name="Comment tracker ping",
            description="",
            category="telemetry",
            severity=Severity.MEDIUM,
            target_class_pattern=".*",
            target_signature=r"Lcom/analytics/Tracker;->ping\(\)V",
            strategy=PatchStrategy.COMMENT_INVOCATION,
        )
        transformer = SmaliTransformer([rule])
        source = (
            ".class public Lcom/lplayer/Main;\n"
            ".method public onStart()V\n"
            "    invoke-static {}, Lcom/analytics/Tracker;->ping()V\n"
            "    return-void\n"
            ".end method\n"
        )
        transformed, results = transformer.transform_content(source, Path("Main.smali"))
        self.assertEqual(len(results), 1)
        self.assertIn("# [PATCHED: commented] invoke-static {}, Lcom/analytics/Tracker;->ping()V", transformed)

    def test_multi_method_rule_aggregates_diff_and_preserves_method_annotations(self):
        file_path = self.fixtures_dir / "AdHelper.smali"
        content = file_path.read_text(encoding="utf-8")

        new_content, results = self.transformer.transform_content(content, file_path)
        self.assertEqual(len(results), 1)
        res = results[0]
        self.assertEqual(res.rule_id, "GMA-002")
        self.assertEqual(res.changes_made, 2)
        self.assertIn("loadAd", res.message)
        self.assertIn("showInterstitial", res.message)
        self.assertIsNotNone(res.diff)
        self.assertIn("InterstitialAd;->load", res.diff)
        self.assertIn("AdHelper;->loadAd", res.diff)

        # Ensure parameter annotations are not orphaned while method annotations are kept
        rule = PatchRule(
            rule_id="ANN-001",
            name="Stub annotated method",
            description="",
            category="adware",
            severity=Severity.HIGH,
            target_class_pattern=".*AnnTarget.*",
            target_method="init",
            strategy=PatchStrategy.STUB_RETURN_VOID,
        )
        t = SmaliTransformer([rule])
        annotated_src = (
            ".class public Lcom/lplayer/AnnTarget;\n"
            ".method public init(Landroid/content/Context;)V\n"
            "    .locals 1\n"
            "    .param p1, \"ctx\"    # Landroid/content/Context;\n"
            "        .annotation build Landroidx/annotation/NonNull;\n"
            "        .end annotation\n"
            "    .end param\n"
            "    .annotation runtime Ljava/lang/Deprecated;\n"
            "    .end annotation\n"
            "    invoke-static {}, Lcom/ads/Sdk;->start()V\n"
            "    return-void\n"
            ".end method\n"
        )
        out, ann_results = t.transform_content(annotated_src, Path("AnnTarget.smali"))
        self.assertEqual(len(ann_results), 1)
        self.assertIn(".annotation runtime Ljava/lang/Deprecated;", out)
        self.assertNotIn("Landroidx/annotation/NonNull;", out)

    def test_target_params_patches_only_matching_overload_and_custom_stub_idempotency(self):
        rules = [
            PatchRule(
                rule_id="OVERLOAD-001",
                name="Patch Context overload",
                description="",
                category="adware",
                severity=Severity.HIGH,
                target_class_pattern=".*OverloadSdk.*",
                target_method="init",
                target_params=r"Landroid/content/Context;",
                strategy=PatchStrategy.STUB_RETURN_VOID,
            ),
            PatchRule(
                rule_id="CUSTOM-001",
                name="Custom stub instructions",
                description="",
                category="anti-tamper",
                severity=Severity.HIGH,
                target_class_pattern=".*OverloadSdk.*",
                target_method="getCode",
                strategy=PatchStrategy.STUB_RETURN_VOID,
                replacement_instructions=[
                    "    .locals 1",
                    "    const/4 v0, 0x2",
                    "    return v0",
                ],
            ),
        ]
        transformer = SmaliTransformer(rules)
        source = (
            ".class public Lcom/lplayer/OverloadSdk;\n"
            ".method public static init()V\n"
            "    .locals 0\n"
            "    invoke-static {}, Lcom/lplayer/Core;->keepMe()V\n"
            "    return-void\n"
            ".end method\n\n"
            ".method public static init(Landroid/content/Context;)V\n"
            "    .locals 0\n"
            "    invoke-static {p0}, Lcom/ads/Sdk;->boot(Landroid/content/Context;)V\n"
            "    return-void\n"
            ".end method\n\n"
            ".method public static getCode()I\n"
            "    .locals 1\n"
            "    .line 12\n"
            "    .prologue\n"
            "    const/4 v0, 0x2\n"
            "    return v0\n"
            ".end method\n"
        )
        out, results = transformer.transform_content(source, Path("OverloadSdk.smali"))
        self.assertEqual([r.rule_id for r in results], ["OVERLOAD-001"])
        self.assertIn("Lcom/lplayer/Core;->keepMe()V", out)
        self.assertNotIn("Lcom/ads/Sdk;->boot", out)
        # CUSTOM-001 already matches normalized instructions despite .line/.prologue, so untouched
        self.assertIn(".line 12", out)

    def test_abstract_native_preserved_package_private_and_int_stubs(self):
        rules = [
            PatchRule(
                rule_id="INIT-PKG",
                name="Stub concrete init",
                description="",
                category="adware",
                severity=Severity.HIGH,
                target_class_pattern=".*",
                exclude_class_pattern=r"^Landroidx/",
                target_method="initialize",
                strategy=PatchStrategy.STUB_RETURN_VOID,
            ),
            PatchRule(
                rule_id="INT-ZERO",
                name="Force int zero",
                description="",
                category="adware",
                severity=Severity.MEDIUM,
                target_class_pattern=".*",
                target_method="getCount|nativeCount",
                strategy=PatchStrategy.STUB_RETURN_INT_ZERO,
            ),
            PatchRule(
                rule_id="INT-ONE",
                name="Force int one",
                description="",
                category="anti-tamper",
                severity=Severity.HIGH,
                target_class_pattern=".*",
                target_method="checkCode",
                strategy=PatchStrategy.STUB_RETURN_INT_ONE,
            ),
        ]
        transformer = SmaliTransformer(rules)
        source = (
            ".class public abstract Lcom/lplayer/ads/MixedSdk;\n"
            ".method public abstract initialize()V\n"
            ".end method\n\n"
            ".method private static native nativeCount()I\n"
            ".end method\n\n"
            ".method initialize()V\n"
            "    .locals 0\n"
            "    invoke-static {}, Lcom/ads/Sdk;->boot()V\n"
            "    return-void\n"
            ".end method\n\n"
            ".method public getCount()I\n"
            "    .locals 1\n"
            "    const/16 v0, 0x2a\n"
            "    return v0\n"
            ".end method\n\n"
            ".method public checkCode()S\n"
            "    .locals 1\n"
            "    const/4 v0, 0x0\n"
            "    return v0\n"
            ".end method\n"
        )
        transformed, results = transformer.transform_content(source, Path("MixedSdk.smali"))
        self.assertEqual({r.rule_id for r in results}, {"INIT-PKG", "INT-ZERO", "INT-ONE"})
        # Abstract and native methods must remain bodyless
        self.assertIn(".method public abstract initialize()V\n.end method", transformed)
        self.assertIn(".method private static native nativeCount()I\n.end method", transformed)
        self.assertNotIn("Lcom/ads/Sdk;->boot", transformed)
        self.assertIn("# [PATCHED: Integer return forced 0]", transformed)
        self.assertIn("# [PATCHED: Integer return forced 1]", transformed)

        # Idempotent on second pass
        second, second_results = transformer.transform_content(transformed, Path("MixedSdk.smali"))
        self.assertEqual(second_results, [])
        self.assertEqual(second, transformed)

        # Excluded class is left completely untouched
        excluded_src = (
            ".class public Landroidx/ads/Helper;\n"
            ".method initialize()V\n"
            "    .locals 0\n"
            "    invoke-static {}, Lcom/ads/Sdk;->boot()V\n"
            "    return-void\n"
            ".end method\n"
        )
        excl_out, excl_results = transformer.transform_content(excluded_src, Path("Helper.smali"))
        self.assertEqual(excl_results, [])
        self.assertEqual(excl_out, excluded_src)


if __name__ == "__main__":
    unittest.main()
