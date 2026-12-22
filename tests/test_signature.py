import unittest

from servo_fuzz.signature import classify, engine_side

ASAN_REPORT = """=================================================================
==4242==ERROR: AddressSanitizer: heap-use-after-free on address 0x60b0000fe1a0 at pc 0x55d0 bp 0x7ff sp 0x7fe
READ of size 8 at 0x60b0000fe1a0 thread T12 (Script#1)
    #0 0x55d0a1 in js_free_value_rt /home/u/.cargo/git/checkouts/servo-quickjs-e4f/cbf02ee/servo-quickjs/quickjs/quickjs.c:5530:13
    #1 0x55d0a2 in JS_FreeValue /home/u/.cargo/git/checkouts/servo-quickjs-e4f/cbf02ee/servo-quickjs/quickjs/quickjs.h:700:9
    #2 0x55d0a3 in mozjs::engine::heap::release_object::h0123456789abcdef /home/u/.cargo/git/checkouts/servo-quickjs-e4f/cbf02ee/mozjs/src/engine/heap.rs:80:5

0x60b0000fe1a0 is located 32 bytes inside of 104-byte region
freed by thread T12 (Script#1) here:
    #0 0x55d0b1 in free
SUMMARY: AddressSanitizer: heap-use-after-free quickjs.c:5530:13 in js_free_value_rt
"""


class ClassifyTest(unittest.TestCase):
    def test_asan(self):
        c = classify("", [ASAN_REPORT], -6, False)
        self.assertEqual(c.kind, "asan")
        self.assertEqual(c.signature, "heap-use-after-free|js_free_value_rt|JS_FreeValue|mozjs::engine::heap::release_object")
        self.assertIn("READ of size 8", c.summary)
        self.assertEqual(engine_side(c), "qjs-engine")

    def test_asan_frame_locations(self):
        report = """==1==ERROR: AddressSanitizer: SEGV on unknown address 0x03e8000614b8 (pc 0x7f13 bp 0x7ffe sp 0x7ffe T0)
    #0 0x7f135cf2f52d in getenv (/lib/x86_64-linux-gnu/libc.so.6+0x48806) (BuildId: a4a7992a8e66555c8141ab2a08a8465ff6e0ea65)
    #1 0x7ba27d991093  (/lib/x86_64-linux-gnu/libgallium.so+0x568093) (BuildId: 0123456789abcdef)
    #2 0x55a8477f09f4 in <gleam::gl::GlFns as gleam::gl::Gl>::shader_source gleam.bae54a1812ce0e60-cgu.03
    #3 0x55c0d603284d in wait_optional_timeout /home/u/.rustup/toolchains/1.97.1-x86_64-unknown-linux-gnu/lib/rustlib/src/rust/library/std/src/sys/sync/condvar/futex.rs:49:17
    #4 0x55a8477b3eff in <webrender::device::gl::Device>::compile_shader /home/u/.cargo/git/checkouts/webrender-1/abc/webrender/src/device/gl.rs:2010:9
"""
        c = classify("", [report], -6, False)
        self.assertEqual(
            c.signature,
            "SEGV|getenv|<gleam::gl::GlFns as gleam::gl::Gl>::shader_source|<webrender::device::gl::Device>::compile_shader",
        )
        self.assertEqual(c.files[1], "gleam.bae54a1812ce0e60-cgu.03")

    def test_asan_oom(self):
        report = "==1==ERROR: AddressSanitizer: requested allocation size 0x10000000000 exceeds maximum supported size"
        self.assertEqual(classify("", [report], -6, False).kind, "oom")

    def test_asan_rss_limit(self):
        report = "==807879==AddressSanitizer: hard rss limit exhausted (3072Mb vs 3076Mb)"
        self.assertEqual(classify("Caught signal 6", [report], -6, False).kind, "oom")

    def test_mozalloc_abort(self):
        output = "memory allocation of 1997982472500 bytes failed\nCaught signal 6 in thread \"GlobalPool#1\""
        report = """==1==ERROR: AddressSanitizer: SEGV on unknown address 0x000000000000 (pc 0x55eb bp 0x7be9 sp 0x7be9 T15)
    #0 0x55ebc2d2a900 in MOZ_CrashSequence(void*, long) /t/mozjs_sys-a/out/build/dist/include/mozilla/Assertions.h:274:3
    #1 0x55ebc2d2a900 in MOZ_Crash(char const*, int, char const*) /t/mozjs_sys-a/out/build/dist/include/mozilla/Assertions.h:415:3
    #2 0x55ebc2d2a900 in mozalloc_abort /t/mozjs_sys-a/out/build/memory/mozalloc/mozalloc_abort.cpp:33:3
    #3 0x55ebc2d2a951 in abort /t/mozjs_sys-a/out/build/memory/mozalloc/mozalloc_abort.cpp:83:3
"""
        c = classify(output, [report], 1, False)
        self.assertEqual(c.kind, "oom")
        self.assertEqual(c.signature, classify(output, [], -6, False).signature)

    def test_moz_crash_after_panic(self):
        output = "attempt to add with overflow (thread main, at /c/euclid-0.22.11/src/box2d.rs:139)"
        report = """==1==ERROR: AddressSanitizer: SEGV on unknown address 0x000000000000 (pc 0x55de bp 0x7fff sp 0x7fff T0)
    #0 0x55de56d6c31b in MOZ_CrashSequence(void*, long) /t/mozjs_sys-a/out/build/dist/include/mozilla/Assertions.h:274:3
    #1 0x55de56d6c31b in mozilla::detail::MutexImpl::~MutexImpl() /c/mozjs_sys-153.3.0-3/mozjs/mozglue/misc/Mutex_posix.cpp:118:5
    #3 0x7f8030973bbd in exit (/lib/x86_64-linux-gnu/libc.so.6+0x47bbd)
"""
        self.assertEqual(classify(output, [report], 1, False).kind, "panic")
        self.assertEqual(classify("", [report], 1, False).kind, "asan")

    def test_verifier(self):
        output = "QuickJS tracing verifier: 0x7f00deadbeef (Document) marked 2 times in one GC, Rust holds 1 counted references"
        c = classify(output, [], -6, False)
        self.assertEqual(c.kind, "verifier")
        self.assertEqual(c.signature, "X (Document) marked N times in one GC, Rust holds N counted references")

    def test_assert(self):
        output = "servoshell: /x/quickjs.c:2567: JS_FreeRuntime: Assertion `list_empty(&rt->gc_obj_list)' failed."
        c = classify(output, [], -6, False)
        self.assertEqual((c.kind, c.signature), ("qjs-assert", "JS_FreeRuntime|list_empty(&rt->gc_obj_list)"))

    def test_stack_overflow(self):
        output = "\nthread 'Script#3' has overflowed its stack\nfatal runtime error: stack overflow, aborting"
        self.assertEqual(classify(output, [], -6, False).signature, "Script")

    def test_unimplemented(self):
        output = "`JS_GetFunctionScript` is not implemented (thread Script#1, at /x/mozjs/src/sys/generated.rs:12)\n   0: servoshell::backtrace::print"
        c = classify(output, [], -11, False)
        self.assertEqual((c.kind, c.signature), ("unimplemented", "JS_GetFunctionScript"))

    def test_panic_in_dependency(self):
        output = (
            "called `Option::unwrap()` on a `None` value (thread Layout#2, at "
            "/home/u/.cargo/registry/src/index.crates.io-1949cf8c6b5b557f/euclid-0.22.14/src/size.rs:123)\n"
            "   0: servoshell::backtrace::print\n   1: servoshell::panic_hook::panic_hook\n   2: euclid::size::Size2D::new"
        )
        c = classify(output, [], -11, False)
        self.assertEqual(c.kind, "panic")
        self.assertEqual(c.signature, "euclid/src/size.rs|called `Option::unwrap()` on a `None` value")
        self.assertEqual(c.frames[-1], "euclid::size::Size2D::new")

    def test_panic_in_generated_code(self):
        for build in ("fuzz-qjs-asan/x86_64-unknown-linux-gnu/checked-release/build/servo-script-bindings-b03f629e2affcc17",
                      "fuzz-sm-asan/x86_64-unknown-linux-gnu/checked-release/build/servo-script-bindings-9480291b14d951b2"):
            output = f"no incumbent global (thread Script#1, at /var/target/{build}/out/Bindings/PerformanceBinding.rs:1235)"
            self.assertEqual(classify(output, [], 1, False).signature, "servo-script-bindings/out/Bindings/PerformanceBinding.rs|no incumbent global")

    def test_panic_numbers_normalized(self):
        output = "index out of bounds: the len is 3 but the index is 7 (thread Script#1, at components/script/dom/x.rs:5)"
        self.assertEqual(classify(output, [], 1, False).signature, "components/script/dom/x.rs|index out of bounds: the len is N but the index is N")

    def test_signal(self):
        output = "Caught signal 11\n   0: servoshell::backtrace::print\n   1: servoshell::crash_handler::handler\n   2: __restore_rt\n   3: webrender::renderer::Renderer::render\n   4: servo::Servo::spin_event_loop"
        c = classify(output, [], -11, False)
        self.assertEqual((c.kind, c.signature), ("signal", "11|webrender::renderer::Renderer::render|servo::Servo::spin_event_loop"))

    def test_rss_limit_through_mozalloc_is_oom(self):
        report = "==1==AddressSanitizer: hard rss limit exhausted (4096Mb vs 4231Mb)\n    #0 0x1 in mozalloc_abort x.cpp:1:1\n"
        self.assertEqual(classify("", [report], None, True).kind, "oom")

    def test_panic_site(self):
        servo = "boom (thread Script#1, at /w/fuzz/components/script/dom/a.rs:7)"
        self.assertEqual(classify(servo, [], 1, False).location, "components/script/dom/a.rs:7")
        dependency = (
            "boom (thread Script#1, at /home/u/.cargo/registry/src/index.crates.io-1949cf8c6b5b557f/euclid-0.22.14/src/point.rs:471)\n"
            "   0: panic\n"
            "             at /rustc/abc/library/core/src/panicking.rs:150:5\n"
            "   1: moveTo\n"
            "             at /w/fuzz/components/script/dom/window/window.rs:2203:64\n"
            "   2: other\n"
            "             at /w/fuzz/components/script/dom/b.rs:1:1\n"
        )
        c = classify(dependency, [], 1, False)
        self.assertEqual(c.signature, "euclid/src/point.rs|boom")
        self.assertEqual(c.location, "euclid/src/point.rs:471 < components/script/dom/window/window.rs:2203")

    def test_plain_outcomes(self):
        self.assertEqual(classify("", [], 0, False).kind, "ok")
        self.assertEqual(classify("", [], None, True).kind, "timeout")
        self.assertEqual(classify("", [], 3, False).kind, "exit")


if __name__ == "__main__":
    unittest.main()
