# Third-Party Notices

Kwikr is licensed under the **GNU General Public License v3.0 (GPL-3.0)** — see [LICENSE](./LICENSE).

The following third-party open-source components are bundled locally inside `public/` so Kwikr operates offline with zero external runtime CDN dependencies:

## jsQR

- **File**: `public/jsqr.min.js`
- **Version**: `1.4.0`
- **Source**: <https://github.com/cozmo/jsQR>
- **License**: **Apache License 2.0** (compatible with GPL-3.0)
- **Purpose**: Pure JavaScript QR code decoder used as an automatic fallback for in-app camera and photo QR scanning on browsers without the native `BarcodeDetector` API (such as iOS Safari).

Copyright (c) 2018 Cosmo Wolfe. Licensed under the Apache License, Version 2.0. You may obtain a copy of the License at <http://www.apache.org/licenses/LICENSE-2.0>.

## xterm.js

- **Files**: `public/vendor/xterm.js`, `public/vendor/xterm.css`
- **Version**: `5.5.0`
- **Source**: <https://github.com/xtermjs/xterm.js>
- **License**: **MIT License** (compatible with GPL-3.0)
- **Purpose**: Browser terminal emulator used by Kwikr's built-in WebSSH client.

Copyright (c) 2017-2024 The xterm.js authors.

## @xterm/addon-fit

- **File**: `public/vendor/addon-fit.js`
- **Version**: `0.10.0`
- **Source**: <https://github.com/xtermjs/xterm.js>
- **License**: **MIT License** (compatible with GPL-3.0)
- **Purpose**: Automatically resizes the xterm.js terminal to fit its container and triggers SSH window-change events.

Copyright (c) 2017-2024 The xterm.js authors.
