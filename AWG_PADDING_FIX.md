# AWG S4 first-packet failure investigation

Unmodified native core v3.1.20260814: TestTwoDevicePing passed; TestAWGDevicePing failed both directions on Windows (run 47204225925). Prior logs show handshake initiations/responses succeeded, but payload did not transit. This isolates a difference in AWG settings, not proof of the exact cause.

Source inspection: device.NewDevice starts RoutineReadFromTUN before IPC completes. The reader captures device.paddings.transport (S4) and blocks in TUN.Read. When IPC sets nonzero S4 while that read is blocked, the first completed plaintext remains at the old offset and elem.padding uses the stale value. The receiver expects the new S4 and can reject that transport message. This is a concrete defect candidate that explains successful handshake but failed initial data.

scripts/patch-awg-core.py verifies the pinned module version and go.sum, copies it, checks the exact old source context, and rebases plaintext after Read returns to the current S4 before encryption, with bounded in-place overlap-safe copy. It preserves S4 and all other AWG fields. The patched module is used both in the actual DLL build and the independent peer test. No weakening of the failing test: repeat the original TestAWGDevicePing five times plus explicit buffer-move regressions. The original baseline test remains required. No claim that concurrent live S4 mutation or all AWG parameters have been qualified; production uses a fresh native worker per configuration.

This is a local downstream patch, not an upstream official fix. Record original/patched SHA256 in CI and retain the patch with corresponding source when distributing the binary. Release requires successful CI and real native data-path verification.
