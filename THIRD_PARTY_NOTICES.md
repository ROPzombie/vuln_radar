# Third-party notices

Code or data copied into this repository from other projects, with their
licences. Dependencies installed by uv and pnpm are not listed here; their
licences ship with each package.

## Procrastinate

`backend/src/bgk_vuln_radar/migrations/sql/procrastinate-3.10.0-schema.sql` is
the database schema of Procrastinate 3.10.0, copied so the first migration
always creates the same job-queue schema.

- Source: https://github.com/procrastinate-org/procrastinate
- Licence: MIT

```
MIT License

Copyright (c) 2019-2021, PeopleDoc
Copyright (c) 2021-2023, Joachim Jablon, Eric Lemoine
Copyright (c) 2024-, Joachim Jablon, Kai Schlamp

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

## VulnRadar (planned)

Phase 1 adapts feed download and CVE parsing code from VulnRadar
(https://github.com/RogoLabs/VulnRadar, MIT licence, see docs/PLAN.md,
"Reuse from VulnRadar"). Its licence text goes here together with that code.
