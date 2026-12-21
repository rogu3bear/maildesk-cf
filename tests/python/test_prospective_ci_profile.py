"""Finite pure metadata declarations; never reads environment or executes CI."""
from dataclasses import replace
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "scripts"))
from prospective_ci_profile import (Profile, Environment, Tool, Descriptor, EffectRoot, STEPS, TOOLS, SOURCES, COMMAND, REPO_EFFECTS,
                                    describe, require_execution, UnsupportedCIExecution)


def profile():
    effects=tuple(EffectRoot(k,"/example/maildesk/"+v) for k,v in REPO_EFFECTS.items())+(
        EffectRoot("operation_proof","/example/maildesk/var/proof/example"), EffectRoot("bun_cache","/example/cache/bun"),
        EffectRoot("cargo_home","/example/cache/cargo"), EffectRoot("rustup_home","/example/cache/rustup"),
        EffectRoot("user_cache","/example/cache/user"), EffectRoot("temporary","/example/tmp"))
    return Profile("public_ordinary_ci", "/example/maildesk", "a"*40, COMMAND, STEPS,
                   (Environment("PATH", "b"*64, "explicit_literal"), Environment("LANG", "c"*64, "explicit_literal")),
                   tuple(Tool(n, "/bin/bash" if n == "bash" else "/example/tools/"+n, "d"*64) for n in TOOLS),
                   (Descriptor(5,0,"stdin",1,5), Descriptor(6,1,"stdout",1,6), Descriptor(7,2,"stderr",1,7),
                    Descriptor(3,3,"control_in",1,3), Descriptor(4,4,"control_out",1,4), Descriptor(8,8,"lease",1,8),
                    Descriptor(9,9,"cwd",1,9)),
                   tuple((n,"e"*64) for n in SOURCES), effects, ("/example/maildesk", "/example/tools", "/bin"),
                   tuple(e.path for e in effects), ("/example/maildesk/.env",), "f"*64, "1"*64)


class ProfileTests(unittest.TestCase):
    def test_01_complete_specification_still_cannot_execute(self):
        result = describe(profile())
        self.assertEqual(result["kind"], "INACTIVE_CI_CAPABILITY_DECLARATION")
        self.assertEqual(len(result["blocked_by"]), 6)
        self.assertIn("public ordinary CI only", result["consumer_scope"])
        self.assertIn("declaration only", result["payload_control_policy"])
        with self.assertRaises(UnsupportedCIExecution):
            require_execution()

    def test_02_shortened_reordered_or_unbound_checks_rejected(self):
        p = profile()
        for bad in (replace(p, consumer="private_ci"), replace(p, consumer="public_source_qualification"),
                    replace(p, steps=STEPS[:-1]), replace(p, steps=STEPS[::-1]), replace(p, source_bindings=p.source_bindings[:-1]),
                    replace(p, command=("/bin/true",)), replace(p, tools=p.tools[:-1]),
                    replace(p, resource_request_sha256=""), replace(p, preservation_pins_sha256="")):
            with self.assertRaises(ValueError):
                describe(bad)

    def test_03_ambient_secret_wrapper_and_home_rebinding_refused(self):
        p = profile()
        for extra in (Environment("UNDECLARED_VALUE", "a"*64, "original_parent"),
                      Environment("RUSTC_WRAPPER", "a"*64, "explicit_literal"),
                      Environment("HOME", "a"*64, "explicit_literal"), Environment("PATH", "a"*64, "explicit_literal")):
            with self.assertRaises(ValueError):
                describe(replace(p, environment=p.environment+(extra,)))
        describe(replace(p, environment=p.environment+(Environment("HOME", "a"*64, "original_parent"),)))

    def test_04_control_aliases_and_lease_remapping_refused(self):
        p = profile()
        for index, field, value in ((5,"target",10), (4,"source",8), (3,"role","lease"), (0,"target",2), (6,"source",8)):
            fds=list(p.descriptors); fds[index]=replace(fds[index], **{field:value})
            with self.assertRaises(ValueError):
                describe(replace(p, descriptors=tuple(fds)))
        with self.assertRaises(ValueError):
            describe(replace(p, descriptors=p.descriptors+(Descriptor(10,10,"control_in",1,10),)))

    def test_05_path_or_configuration_omission_refused(self):
        p = profile()
        for bad in (replace(p, repository="/example/../maildesk"), replace(p, denied_config_files=("/example/other",)),
                    replace(p, write_roots=("/example/tmp",)), replace(p, read_roots=("relative",)),
                    replace(p, effect_roots=p.effect_roots[:-1])):
            with self.assertRaises(ValueError):
                describe(bad)

    def test_06_malformed_nested_values_do_not_execute_equality(self):
        class Trap:
            def __eq__(self, other):
                raise AssertionError("unvalidated equality")

        p = profile()
        for bad in (replace(p, tree=Trap()), replace(p, steps=(Trap(),)*len(STEPS)),
                    replace(p, environment=(Environment(Trap(),"a"*64,"explicit_literal"),)*2),
                    replace(p, descriptors=(Descriptor(Trap(),0,"stdin",1,1),)*7)):
            with self.assertRaises(ValueError):
                describe(bad)


if __name__ == "__main__":
    unittest.main()
