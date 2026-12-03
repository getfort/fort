# Fort operator console

The browser console of design/17: a TypeScript app that fortd serves on `console.listen`. It talks
to Fort only through gRPC-web on its own origin, and loads nothing from anywhere else.

## See it now: the demo

```bash
cargo xtask console dev
```

Then open <http://127.0.0.1:5173>. The demo runs the console on the data of the reference screens
in `docs/design/mocks/console/`, with no fortd: 7 agents, 3 approvals waiting, the active bundle
and the ledger summary. A tag in the corner says "Demo data". Stop it with Ctrl-C.

## What you need

Exactly **node 22.23.4** and **pnpm 10.28.0** (the checks refuse any other version):

- node: from <https://nodejs.org/dist/v22.23.4/>, or `nvm install 22.23.4`;
- pnpm: `npm install -g pnpm@10.28.0`, or `corepack enable` (it reads `packageManager`).

Rust-only work never needs them: `cargo xtask check` runs the console checks only when
`console/` or `proto/` changed.

## Commands

| Command | What it does |
|---|---|
| `cargo xtask console dev` | the demo above |
| `cargo xtask console check` | versions, generated code, tsc, eslint, knip, vitest, licences, `pnpm audit`, a build and the `dist` scan |
| `cargo xtask console build` | builds `console/dist` (which fortd embeds) and scans it |
| `pnpm --dir console test` | the vitest suite only |
| `pnpm --dir console gen` | regenerates `src/gen/` from `proto/fort/v1` after a proto change |

## Layout

- `src/gen/`: generated API clients. Don't edit; run `pnpm gen`.
- `src/api/`: the transport (gRPC-web, CSRF header, session, error mapping), `useClient` and `useRpc`.
- `src/design/`: direction A's tokens and components. Pages use only these.
- `src/shell/`: the sidebar, top bar, session banner, routes and the stop button (`shell/stop/` belongs to M22d).
- `src/pages/<screen>/`: one folder per screen, each owned by its page card.
- `src/demo/`: the demo. `seed.ts` holds the mocks' data; page cards reuse it and add to `services.ts`.

## Rules for page cards

- **Text from the API is text** (CON-010): render it as `{value}` in JSX, never as HTML, a URL
  attribute or a `title`. eslint refuses `dangerouslySetInnerHTML`, `innerHTML`, `style` props and
  `title` on DOM elements.
- **Nothing from another origin** (CON-005): the `dist` scan fails on any absolute URL not listed in
  `urls.allow`, on inline scripts and styles, and on demo code in a production build.
- Use `src/design/` only. A missing component is added there, with a snapshot in `tests/design.test.tsx`.
- New runtime dependencies are a planned change in the card's plan (design/17 §2.5).
