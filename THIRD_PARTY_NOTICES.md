# Third-party notices

Lantern includes code and prebuilt components from the projects below. Their
licenses apply to those portions of the source tree and to the binaries built
from them.

## TrollInstallerX

- Project: TrollInstallerX by alfiecg24
- Source: https://github.com/alfiecg24/TrollInstallerX
- Reference commit: `863f3b7`
- License: MIT (full text below; a copy is kept at
  `Helpers/exploit/tix/LICENSE.md`)

Lantern's Lantern Helper (stage 1) ports the kernel step from
TrollInstallerX into `Helpers/exploit/tix/`:

- `kfd/` (kfd exploit code and headers)
- `libjailbreak/` (subset needed by the indirect kfd flow: info, kernel,
  primitives, primitives_IOSurface, translation, util, vnode, headers)
- `patchfinder/` (kernelcache patchfinder)
- `External/include/` (headers) and `External/lib/` (prebuilt `libxpf.dylib`,
  `libgrabkernel2.a`, `libpartial.a`)
- `Helpers/src/lantern-takeover.m` is Lantern's own code; it calls the ported
  functions and keeps the TrollInstallerX copyright notice in its header.

The original copyright notice is kept in the ported files and in
`Helpers/exploit/tix/LICENSE.md`.

### MIT License (TrollInstallerX)

```
MIT License

Copyright (c) 2024 alfiecg24

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```

## kfd

- Project: kfd by felix-pb
- Source: https://github.com/felix-pb/kfd
- License: MIT License (see the upstream repository for the full copyright
  notice)

Lantern uses kfd through the copy vendored in TrollInstallerX
(`Helpers/exploit/tix/kfd/` and `Helpers/exploit/tix/External/`). The kfd
authors keep their copyright and MIT terms.

## Vendored prebuilt libraries from TrollInstallerX

`Helpers/exploit/tix/External/lib/` contains unmodified prebuilt libraries
from TrollInstallerX commit `863f3b7`:

- `libxpf.dylib` (kernel patchfinder used by the ported code)
- `libgrabkernel2.a` (kernelcache download helper)
- `libpartial.a` (partial-zipper helper used by `libgrabkernel2`)

See the TrollInstallerX repository and the upstream projects for their
licenses and sources.

## Not included

- No code from SideStore (AGPL-3.0) is copied or used.
- No code from TrollStore is copied or used.
- Lantern's CoreTrust signer, helper commands, Swift packages and UI are
  Lantern's own code, except where noted above.
