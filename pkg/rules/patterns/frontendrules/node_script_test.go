package frontendrules

import (
	"maps"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/aiseeq/glint/pkg/core"
	"github.com/aiseeq/glint/pkg/rules/patterns/internal/patternkit"
	"github.com/aiseeq/glint/pkg/rules/rulestest"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestFrontendMoneyArithmeticServerCode runs the rule on whole files, each in
// its own project, with the package.json of a Next.js project in the
// directories next names. Marked lines say where the code runs: B (browser:
// the finding stays), S (server: no finding), G (server code the rule cannot
// tell from browser code).
//
// The decision is by file: a file without JSX is server code when it starts
// with a shebang, opens with "use server", imports a node: module or a server
// package in its header (statically or by require), or is an API route of a
// Next.js project; any other file, every .tsx or .jsx file and every file
// whose raw text has something like a JSX tag (</ p>, </_Row>, <br / >) keep
// the findings they had before. So S lines stay where the only sign was a
// builtin named without node:, a node global, a type-only or a dynamic
// import, an import or a require below the header, a tag in a string of a
// script, or a data function or "use server" body beside a component
// (n_child_process, n2_process_exit, n_dynamic_import,
// s22_import_after_long_header, v_s05_fastify_require_called,
// w_s04_require_in_ternary_after_paren, s05_shebang_html_template,
// m2_gsp_let, r01_loader_function, x13_use_server_in_fn_body and the others
// with S lines found below).
func TestFrontendMoneyArithmeticServerCode(t *testing.T) {
	tests := []struct {
		name, path string
		next       []string          // directories whose package.json depends on next
		others     map[string]string // other package.json files by directory
		want       []int
		source     string
	}{
		{"b_baseurl_constants", "src/components/Price.tsx", nil, map[string]string{"": `{ "private": true, "type": "module", "dependencies": { "react": "^18.2.0", "react-dom": "^18.2.0", "vite": "^5.0.0", "buffer": "^6.0.3", "events": "^3.3.0", "util": "^0.12.5", "url": "^0.11.3", "process": "^0.11.10", "assert": "^2.1.0", "querystring-es3": "^0.2.1", "punycode": "^2.3.1" } }
`}, []int{3}, `import { CURRENCY } from 'constants/currency';
export function Cart({ items }: { items: { amount: string }[] }) {
  const total = items.reduce((sum, i) => sum + parseFloat(i.amount), 0);
  return <div>{total}</div>;
}
`},
		{"b_baseurl_domain", "src/components/Order.tsx", nil, map[string]string{"": `{ "private": true, "type": "module", "dependencies": { "react": "^18.2.0", "react-dom": "^18.2.0", "vite": "^5.0.0", "buffer": "^6.0.3", "events": "^3.3.0", "util": "^0.12.5", "url": "^0.11.3", "process": "^0.11.10", "assert": "^2.1.0", "querystring-es3": "^0.2.1", "punycode": "^2.3.1" } }
`}, []int{3}, `import { Order } from 'domain/order';
export function Cart({ items }: { items: { amount: string }[] }) {
  const total = items.reduce((sum, i) => sum + parseFloat(i.amount), 0);
  return <div>{total}</div>;
}
`},
		{"b_baseurl_events", "src/components/Track.tsx", nil, map[string]string{"": `{ "private": true, "type": "module", "dependencies": { "react": "^18.2.0", "react-dom": "^18.2.0", "vite": "^5.0.0", "buffer": "^6.0.3", "events": "^3.3.0", "util": "^0.12.5", "url": "^0.11.3", "process": "^0.11.10", "assert": "^2.1.0", "querystring-es3": "^0.2.1", "punycode": "^2.3.1" } }
`}, []int{3}, `import { trackPurchase } from 'events/analytics';
export function Cart({ items }: { items: { amount: string }[] }) {
  const total = items.reduce((sum, i) => sum + parseFloat(i.amount), 0);
  return <div>{total}</div>;
}
`},
		{"b_fs_extra_string", "src/Cart.tsx", nil, map[string]string{"": `{ "private": true, "type": "module", "dependencies": { "react": "^18.2.0", "react-dom": "^18.2.0", "vite": "^5.0.0", "buffer": "^6.0.3", "events": "^3.3.0", "util": "^0.12.5", "url": "^0.11.3", "process": "^0.11.10", "assert": "^2.1.0", "querystring-es3": "^0.2.1", "punycode": "^2.3.1" } }
`}, []int{3}, `const s = "import fs from 'node:fs'";
export function Cart({ items }: { items: { amount: string }[] }) {
  const total = items.reduce((sum, i) => sum + parseFloat(i.amount), 0);
  return <div>{total}</div>;
}
`},
		{"b_hook", "src/hooks/useTotal.ts", nil, map[string]string{"": `{ "private": true, "type": "module", "dependencies": { "react": "^18.2.0", "react-dom": "^18.2.0", "vite": "^5.0.0", "buffer": "^6.0.3", "events": "^3.3.0", "util": "^0.12.5", "url": "^0.11.3", "process": "^0.11.10", "assert": "^2.1.0", "querystring-es3": "^0.2.1", "punycode": "^2.3.1" } }
`}, []int{5}, `import { useMemo } from 'react';
type Lot = { price: number; count: number };
const lots = [] as Lot[];
const fee = 0.05;
export const revenue = lots.reduce((sum, lot) => sum + lot.price * lot.count * (1 - fee), 0);
`},
		{"b_lazy_import", "src/App.tsx", nil, map[string]string{"": `{ "private": true, "type": "module", "dependencies": { "react": "^18.2.0", "react-dom": "^18.2.0", "vite": "^5.0.0", "buffer": "^6.0.3", "events": "^3.3.0", "util": "^0.12.5", "url": "^0.11.3", "process": "^0.11.10", "assert": "^2.1.0", "querystring-es3": "^0.2.1", "punycode": "^2.3.1" } }
`}, []int{4}, `import React from 'react';
const Page = React.lazy(() => import('./Page'));
export function Cart({ items }: { items: { amount: string }[] }) {
  const total = items.reduce((sum, i) => sum + parseFloat(i.amount), 0);
  return <div>{total}</div>;
}
`},
		{"b_member_require", "src/lib/x.ts", nil, map[string]string{"": `{ "private": true, "type": "module", "dependencies": { "react": "^18.2.0", "react-dom": "^18.2.0", "vite": "^5.0.0", "buffer": "^6.0.3", "events": "^3.3.0", "util": "^0.12.5", "url": "^0.11.3", "process": "^0.11.10", "assert": "^2.1.0", "querystring-es3": "^0.2.1", "punycode": "^2.3.1" } }
`}, []int{6}, `declare const loader: { require(m: string): unknown };
loader.require('fs');
type Lot = { price: number; count: number };
const lots = [] as Lot[];
const fee = 0.05;
export const revenue = lots.reduce((sum, lot) => sum + lot.price * lot.count * (1 - fee), 0);
`},
		{"b_next_page_fs_component", "pages/blog.tsx", []string{""}, nil, []int{8}, `import fs from 'fs';
import path from 'path';
export async function getStaticProps() {
  const items = JSON.parse(fs.readFileSync(path.join(process.cwd(), 'items.json'), 'utf8'));
  return { props: { items } };
}
export function Cart({ items }: { items: { amount: string }[] }) {
  const total = items.reduce((sum, i) => sum + parseFloat(i.amount), 0);
  return <div>{total}</div>;
}
`},
		{"b_next_page_ssr", "pages/cart.tsx", []string{""}, nil, []int{4}, `import type { GetServerSideProps } from 'next';
export const getServerSideProps: GetServerSideProps = async () => ({ props: { items: [] } });
export function Cart({ items }: { items: { amount: string }[] }) {
  const total = items.reduce((sum, i) => sum + parseFloat(i.amount), 0);
  return <div>{total}</div>;
}
`},
		{"b_next_use_client", "app/cart/Cart.tsx", []string{""}, nil, []int{4}, `'use client';
import { useState } from 'react';
export function Cart({ items }: { items: { amount: string }[] }) {
  const total = items.reduce((sum, i) => sum + parseFloat(i.amount), 0);
  return <div>{total}</div>;
}
`},
		{"b_next_use_client_buffer", "app/wallet/Wallet.tsx", []string{""}, nil, []int{4}, `'use client';
import { Buffer } from 'buffer';
export function Cart({ items }: { items: { amount: string }[] }) {
  const total = items.reduce((sum, i) => sum + parseFloat(i.amount), 0);
  return <div>{total}</div>;
}
`},
		{"b_npm_assert", "src/lib/check.ts", nil, map[string]string{"": `{ "private": true, "type": "module", "dependencies": { "react": "^18.2.0", "react-dom": "^18.2.0", "vite": "^5.0.0", "buffer": "^6.0.3", "events": "^3.3.0", "util": "^0.12.5", "url": "^0.11.3", "process": "^0.11.10", "assert": "^2.1.0", "querystring-es3": "^0.2.1", "punycode": "^2.3.1" } }
`}, []int{5}, `import assert from 'assert';
type Lot = { price: number; count: number };
const lots = [] as Lot[];
const fee = 0.05;
export const revenue = lots.reduce((sum, lot) => sum + lot.price * lot.count * (1 - fee), 0);
`},
		{"b_npm_buffer", "src/components/Wallet.tsx", nil, map[string]string{"": `{ "private": true, "type": "module", "dependencies": { "react": "^18.2.0", "react-dom": "^18.2.0", "vite": "^5.0.0", "buffer": "^6.0.3", "events": "^3.3.0", "util": "^0.12.5", "url": "^0.11.3", "process": "^0.11.10", "assert": "^2.1.0", "querystring-es3": "^0.2.1", "punycode": "^2.3.1" } }
`}, []int{3}, `import { Buffer } from 'buffer';
export function Cart({ items }: { items: { amount: string }[] }) {
  const total = items.reduce((sum, i) => sum + parseFloat(i.amount), 0);
  return <div>{total}</div>;
}
`},
		{"b_npm_buffer_slash", "src/components/Wallet.tsx", nil, map[string]string{"": `{ "private": true, "type": "module", "dependencies": { "react": "^18.2.0", "react-dom": "^18.2.0", "vite": "^5.0.0", "buffer": "^6.0.3", "events": "^3.3.0", "util": "^0.12.5", "url": "^0.11.3", "process": "^0.11.10", "assert": "^2.1.0", "querystring-es3": "^0.2.1", "punycode": "^2.3.1" } }
`}, []int{3}, `import { Buffer } from 'buffer/';
export function Cart({ items }: { items: { amount: string }[] }) {
  const total = items.reduce((sum, i) => sum + parseFloat(i.amount), 0);
  return <div>{total}</div>;
}
`},
		{"b_npm_events", "src/lib/bus.ts", nil, map[string]string{"": `{ "private": true, "type": "module", "dependencies": { "react": "^18.2.0", "react-dom": "^18.2.0", "vite": "^5.0.0", "buffer": "^6.0.3", "events": "^3.3.0", "util": "^0.12.5", "url": "^0.11.3", "process": "^0.11.10", "assert": "^2.1.0", "querystring-es3": "^0.2.1", "punycode": "^2.3.1" } }
`}, []int{5}, `import { EventEmitter } from 'events';
type Lot = { price: number; count: number };
const lots = [] as Lot[];
const fee = 0.05;
export const revenue = lots.reduce((sum, lot) => sum + lot.price * lot.count * (1 - fee), 0);
`},
		{"b_npm_process", "src/main.tsx", nil, map[string]string{"": `{ "private": true, "type": "module", "dependencies": { "react": "^18.2.0", "react-dom": "^18.2.0", "vite": "^5.0.0", "buffer": "^6.0.3", "events": "^3.3.0", "util": "^0.12.5", "url": "^0.11.3", "process": "^0.11.10", "assert": "^2.1.0", "querystring-es3": "^0.2.1", "punycode": "^2.3.1" } }
`}, []int{3}, `import process from 'process';
export function Cart({ items }: { items: { amount: string }[] }) {
  const total = items.reduce((sum, i) => sum + parseFloat(i.amount), 0);
  return <div>{total}</div>;
}
`},
		{"b_npm_punycode", "src/lib/idn.ts", nil, map[string]string{"": `{ "private": true, "type": "module", "dependencies": { "react": "^18.2.0", "react-dom": "^18.2.0", "vite": "^5.0.0", "buffer": "^6.0.3", "events": "^3.3.0", "util": "^0.12.5", "url": "^0.11.3", "process": "^0.11.10", "assert": "^2.1.0", "querystring-es3": "^0.2.1", "punycode": "^2.3.1" } }
`}, []int{5}, `import punycode from 'punycode/';
type Lot = { price: number; count: number };
const lots = [] as Lot[];
const fee = 0.05;
export const revenue = lots.reduce((sum, lot) => sum + lot.price * lot.count * (1 - fee), 0);
`},
		{"b_npm_querystring", "src/lib/qs.ts", nil, map[string]string{"": `{ "private": true, "type": "module", "dependencies": { "react": "^18.2.0", "react-dom": "^18.2.0", "vite": "^5.0.0", "buffer": "^6.0.3", "events": "^3.3.0", "util": "^0.12.5", "url": "^0.11.3", "process": "^0.11.10", "assert": "^2.1.0", "querystring-es3": "^0.2.1", "punycode": "^2.3.1" } }
`}, []int{5}, `import qs from 'querystring';
type Lot = { price: number; count: number };
const lots = [] as Lot[];
const fee = 0.05;
export const revenue = lots.reduce((sum, lot) => sum + lot.price * lot.count * (1 - fee), 0);
`},
		{"b_npm_url", "src/lib/link.ts", nil, map[string]string{"": `{ "private": true, "type": "module", "dependencies": { "react": "^18.2.0", "react-dom": "^18.2.0", "vite": "^5.0.0", "buffer": "^6.0.3", "events": "^3.3.0", "util": "^0.12.5", "url": "^0.11.3", "process": "^0.11.10", "assert": "^2.1.0", "querystring-es3": "^0.2.1", "punycode": "^2.3.1" } }
`}, []int{5}, `import { parse } from 'url';
type Lot = { price: number; count: number };
const lots = [] as Lot[];
const fee = 0.05;
export const revenue = lots.reduce((sum, lot) => sum + lot.price * lot.count * (1 - fee), 0);
`},
		{"b_npm_util", "src/lib/log.ts", nil, map[string]string{"": `{ "private": true, "type": "module", "dependencies": { "react": "^18.2.0", "react-dom": "^18.2.0", "vite": "^5.0.0", "buffer": "^6.0.3", "events": "^3.3.0", "util": "^0.12.5", "url": "^0.11.3", "process": "^0.11.10", "assert": "^2.1.0", "querystring-es3": "^0.2.1", "punycode": "^2.3.1" } }
`}, []int{5}, `import { inspect } from 'util';
type Lot = { price: number; count: number };
const lots = [] as Lot[];
const fee = 0.05;
export const revenue = lots.reduce((sum, lot) => sum + lot.price * lot.count * (1 - fee), 0);
`},
		{"b_polyfill_side_effect", "src/main.tsx", nil, map[string]string{"": `{ "private": true, "type": "module", "dependencies": { "react": "^18.2.0", "react-dom": "^18.2.0", "vite": "^5.0.0", "buffer": "^6.0.3", "events": "^3.3.0", "util": "^0.12.5", "url": "^0.11.3", "process": "^0.11.10", "assert": "^2.1.0", "querystring-es3": "^0.2.1", "punycode": "^2.3.1" } }
`}, []int{3}, `import 'buffer';
export function Cart({ items }: { items: { amount: string }[] }) {
  const total = items.reduce((sum, i) => sum + parseFloat(i.amount), 0);
  return <div>{total}</div>;
}
`},
		{"b_react_component", "src/components/Cart.tsx", nil, map[string]string{"": `{ "private": true, "type": "module", "dependencies": { "react": "^18.2.0", "react-dom": "^18.2.0", "vite": "^5.0.0", "buffer": "^6.0.3", "events": "^3.3.0", "util": "^0.12.5", "url": "^0.11.3", "process": "^0.11.10", "assert": "^2.1.0", "querystring-es3": "^0.2.1", "punycode": "^2.3.1" } }
`}, []int{3}, `import React, { useMemo } from 'react';
export function Cart({ items }: { items: { amount: string }[] }) {
  const total = items.reduce((sum, i) => sum + parseFloat(i.amount), 0);
  return <div>{total}</div>;
}
`},
		{"b_remix_route_fs", "app/routes/cart.tsx", nil, map[string]string{"": `{ "private": true, "dependencies": { "@remix-run/react": "^2.0.0" } }
`}, []int{4}, `import fs from 'node:fs';
export async function loader() { return JSON.parse(fs.readFileSync('items.json', 'utf8')); }
export function Cart({ items }: { items: { amount: string }[] }) {
  const total = items.reduce((sum, i) => sum + parseFloat(i.amount), 0);
  return <div>{total}</div>;
}
`},
		{"b_util_dayjs", "src/utils/money.ts", nil, map[string]string{"": `{ "private": true, "type": "module", "dependencies": { "react": "^18.2.0", "react-dom": "^18.2.0", "vite": "^5.0.0", "buffer": "^6.0.3", "events": "^3.3.0", "util": "^0.12.5", "url": "^0.11.3", "process": "^0.11.10", "assert": "^2.1.0", "querystring-es3": "^0.2.1", "punycode": "^2.3.1" } }
`}, []int{5}, `import dayjs from 'dayjs';
type Lot = { price: number; count: number };
const lots = [] as Lot[];
const fee = 0.05;
export const revenue = lots.reduce((sum, lot) => sum + lot.price * lot.count * (1 - fee), 0);
`},
		{"b_vite_main_buffer_polyfill", "src/main.tsx", nil, map[string]string{"": `{ "private": true, "type": "module", "dependencies": { "react": "^18.2.0", "react-dom": "^18.2.0", "vite": "^5.0.0", "buffer": "^6.0.3", "events": "^3.3.0", "util": "^0.12.5", "url": "^0.11.3", "process": "^0.11.10", "assert": "^2.1.0", "querystring-es3": "^0.2.1", "punycode": "^2.3.1" } }
`}, []int{4}, `import { Buffer } from 'buffer';
(window as any).Buffer = Buffer;
export function Cart({ items }: { items: { amount: string }[] }) {
  const total = items.reduce((sum, i) => sum + parseFloat(i.amount), 0);
  return <div>{total}</div>;
}
`},
		{"g_express_only", "server/index.ts", nil, map[string]string{"": `{ "private": true, "type": "module" }
`}, nil, `import express from 'express';
type Lot = { price: number; count: number };
const lots = [] as Lot[];
const fee = 0.05;
export const revenue = lots.reduce((sum, lot) => sum + lot.price * lot.count * (1 - fee), 0);
`},
		{"g_next_api_pages", "pages/api/total.ts", []string{""}, nil, nil, `import type { NextApiRequest, NextApiResponse } from 'next';
type Lot = { price: number; count: number };
const lots = [] as Lot[];
const fee = 0.05;
export const revenue = lots.reduce((sum, lot) => sum + lot.price * lot.count * (1 - fee), 0);

export default function handler(_: NextApiRequest, res: NextApiResponse) { res.json({ revenue }); }
`},
		{"g_next_route", "app/api/orders/route.ts", []string{""}, nil, nil, `import { NextResponse } from 'next/server';
type Lot = { price: number; count: number };
const lots = [] as Lot[];
const fee = 0.05;
export const revenue = lots.reduce((sum, lot) => sum + lot.price * lot.count * (1 - fee), 0);

export async function GET() { return NextResponse.json({ revenue }); }
`},
		{"g_next_use_server", "app/actions.ts", []string{""}, nil, nil, `'use server';
type Lot = { price: number; count: number };
const lots = [] as Lot[];
const fee = 0.05;
export const revenue = lots.reduce((sum, lot) => sum + lot.price * lot.count * (1 - fee), 0);
`},
		{"g_node_global_only", "tools/a.ts", nil, map[string]string{"": `{ "private": true, "type": "module" }
`}, []int{5}, `const input = process.argv[2];
type Lot = { price: number; count: number };
const lots = [] as Lot[];
const fee = 0.05;
export const revenue = lots.reduce((sum, lot) => sum + lot.price * lot.count * (1 - fee), 0);
`},
		{"g_require_sqlite", "tools/a.js", nil, map[string]string{"": `{ "private": true }
`}, nil, `const Database = require('better-sqlite3');
const lots = [];
const fee = 0.05;
const revenue = lots.reduce((sum, lot) => sum + lot.price * lot.count * (1 - fee), 0);
module.exports = { revenue };
`},
		{"g_shebang_bun", "tools/a.ts", nil, map[string]string{"": `{ "private": true, "type": "module" }
`}, nil, `#!/usr/bin/env bun
type Lot = { price: number; count: number };
const lots = [] as Lot[];
const fee = 0.05;
export const revenue = lots.reduce((sum, lot) => sum + lot.price * lot.count * (1 - fee), 0);
`},
		{"g_shebang_tsx", "tools/a.ts", nil, map[string]string{"": `{ "private": true, "type": "module" }
`}, nil, `#!/usr/bin/env tsx
type Lot = { price: number; count: number };
const lots = [] as Lot[];
const fee = 0.05;
export const revenue = lots.reduce((sum, lot) => sum + lot.price * lot.count * (1 - fee), 0);
`},
		{"n_child_process", "tools/a.ts", nil, map[string]string{"": `{ "private": true, "type": "module" }
`}, []int{5}, `import { execSync } from 'child_process';
type Lot = { price: number; count: number };
const lots = [] as Lot[];
const fee = 0.05;
export const revenue = lots.reduce((sum, lot) => sum + lot.price * lot.count * (1 - fee), 0);
`},
		{"n_cjs_require_cjs", "tools/a.cjs", nil, map[string]string{"": `{ "private": true }
`}, []int{4}, `const path = require("path");
const lots = [];
const fee = 0.05;
const revenue = lots.reduce((sum, lot) => sum + lot.price * lot.count * (1 - fee), 0);
module.exports = { revenue };
`},
		{"n_cjs_require_js", "tools/a.js", nil, map[string]string{"": `{ "private": true }
`}, []int{4}, `const { readFileSync } = require('fs');
const lots = [];
const fee = 0.05;
const revenue = lots.reduce((sum, lot) => sum + lot.price * lot.count * (1 - fee), 0);
module.exports = { revenue };
`},
		{"n_dynamic_import", "tools/a.ts", nil, map[string]string{"": `{ "private": true, "type": "module" }
`}, []int{5}, `const fs = await import('node:fs');
type Lot = { price: number; count: number };
const lots = [] as Lot[];
const fee = 0.05;
export const revenue = lots.reduce((sum, lot) => sum + lot.price * lot.count * (1 - fee), 0);
`},
		{"n_express_with_node", "server/index.ts", nil, map[string]string{"": `{ "private": true, "type": "module" }
`}, nil, `import express from 'express';
import { createServer } from 'node:http';
type Lot = { price: number; count: number };
const lots = [] as Lot[];
const fee = 0.05;
export const revenue = lots.reduce((sum, lot) => sum + lot.price * lot.count * (1 - fee), 0);
`},
		{"n_import_multiline", "tools/a.ts", nil, map[string]string{"": `{ "private": true, "type": "module" }
`}, []int{8}, `import {
  readFileSync,
  writeFileSync,
} from 'fs';
type Lot = { price: number; count: number };
const lots = [] as Lot[];
const fee = 0.05;
export const revenue = lots.reduce((sum, lot) => sum + lot.price * lot.count * (1 - fee), 0);
`},
		{"n_import_star_promises", "tools/a.ts", nil, map[string]string{"": `{ "private": true, "type": "module" }
`}, nil, `import * as fs from 'node:fs/promises';
type Lot = { price: number; count: number };
const lots = [] as Lot[];
const fee = 0.05;
export const revenue = lots.reduce((sum, lot) => sum + lot.price * lot.count * (1 - fee), 0);
`},
		{"n_import_type_fs", "tools/a.ts", nil, map[string]string{"": `{ "private": true, "type": "module" }
`}, []int{5}, `import type { Stats } from 'fs';
type Lot = { price: number; count: number };
const lots = [] as Lot[];
const fee = 0.05;
export const revenue = lots.reduce((sum, lot) => sum + lot.price * lot.count * (1 - fee), 0);
`},
		{"n_mjs_http", "server/a.mjs", nil, map[string]string{"": `{ "private": true, "type": "module" }
`}, []int{4}, `import http from 'http';
const lots = [];
const fee = 0.05;
export const revenue = lots.reduce((sum, lot) => sum + lot.price * lot.count * (1 - fee), 0);
`},
		{"n_next_page_fs_static", "pages/blog.tsx", []string{""}, nil, []int{5}, `import fs from 'fs';
import path from 'path';
export async function getStaticProps() {
  const items: { amount: string }[] = JSON.parse(fs.readFileSync(path.join(process.cwd(), 'items.json'), 'utf8'));
  const total = items.reduce((sum, i) => sum + parseFloat(i.amount), 0);
  return { props: { total } };
}
export default function Blog({ total }: { total: number }) { return <div>{total}</div>; }
`},
		{"n_next_rsc_fs", "app/report/page.tsx", []string{""}, nil, []int{3}, `import { readFile } from 'node:fs/promises';
export function Cart({ items }: { items: { amount: string }[] }) {
  const total = items.reduce((sum, i) => sum + parseFloat(i.amount), 0);
  return <div>{total}</div>;
}
`},
		{"n_node_process", "tools/a.ts", nil, map[string]string{"": `{ "private": true, "type": "module" }
`}, nil, `import process from 'node:process';
type Lot = { price: number; count: number };
const lots = [] as Lot[];
const fee = 0.05;
export const revenue = lots.reduce((sum, lot) => sum + lot.price * lot.count * (1 - fee), 0);
`},
		{"n_node_test_runner", "tools/a.ts", nil, map[string]string{"": `{ "private": true, "type": "module" }
`}, nil, `import { readFile } from 'node:fs/promises';
import { parseArgs } from 'node:util';
type Lot = { price: number; count: number };
const lots = [] as Lot[];
const fee = 0.05;
export const revenue = lots.reduce((sum, lot) => sum + lot.price * lot.count * (1 - fee), 0);
`},
		{"n_shebang_abs", "tools/a.ts", nil, map[string]string{"": `{ "private": true, "type": "module" }
`}, nil, `#!/usr/local/bin/node
type Lot = { price: number; count: number };
const lots = [] as Lot[];
const fee = 0.05;
export const revenue = lots.reduce((sum, lot) => sum + lot.price * lot.count * (1 - fee), 0);
`},
		{"n_shebang_crlf", "tools/a.ts", nil, map[string]string{"": `{ "private": true, "type": "module" }
`}, nil, "#!/usr/bin/env node\r\ntype Lot = { price: number; count: number };\nconst lots = [] as Lot[];\nconst fee = 0.05;\nexport const revenue = lots.reduce((sum, lot) => sum + lot.price * lot.count * (1 - fee), 0);\n"},
		{"n_shebang_S", "tools/a.ts", nil, map[string]string{"": `{ "private": true, "type": "module" }
`}, nil, `#!/usr/bin/env -S node --enable-source-maps
type Lot = { price: number; count: number };
const lots = [] as Lot[];
const fee = 0.05;
export const revenue = lots.reduce((sum, lot) => sum + lot.price * lot.count * (1 - fee), 0);
`},
		{"n_side_effect_import", "tools/a.ts", nil, map[string]string{"": `{ "private": true, "type": "module" }
`}, nil, `import 'node:process';
type Lot = { price: number; count: number };
const lots = [] as Lot[];
const fee = 0.05;
export const revenue = lots.reduce((sum, lot) => sum + lot.price * lot.count * (1 - fee), 0);
`},
		{"n_ticket", "tools/report.ts", nil, map[string]string{"": `{ "private": true, "type": "module" }
`}, nil, `#!/usr/bin/env node
// CLI reads prices from JSON, sums the revenue and writes a file; no browser.
import { readFileSync, writeFileSync } from "node:fs";

type Lot = { price: number; count: number };
const lots = JSON.parse(readFileSync(process.argv[2] ?? "lots.json", "utf8")) as Lot[];
const fee = 0.05;
const revenue = lots.reduce((sum, lot) => sum + lot.price * lot.count * (1 - fee), 0);
writeFileSync(process.argv[3] ?? "out.json", JSON.stringify({ revenue: Math.round(revenue) }));
`},
		{"n_ts_import_equals", "tools/a.ts", nil, map[string]string{"": `{ "private": true, "type": "module" }
`}, []int{5}, `import fs = require('fs');
type Lot = { price: number; count: number };
const lots = [] as Lot[];
const fee = 0.05;
export const revenue = lots.reduce((sum, lot) => sum + lot.price * lot.count * (1 - fee), 0);
`},
		{"n_vite_config", "vite.config.ts", nil, map[string]string{"": `{ "private": true, "type": "module", "dependencies": { "react": "^18.2.0", "react-dom": "^18.2.0", "vite": "^5.0.0", "buffer": "^6.0.3", "events": "^3.3.0", "util": "^0.12.5", "url": "^0.11.3", "process": "^0.11.10", "assert": "^2.1.0", "querystring-es3": "^0.2.1", "punycode": "^2.3.1" } }
`}, nil, `import { fileURLToPath } from 'node:url';
import { defineConfig } from 'vite';
type Lot = { price: number; count: number };
const lots = [] as Lot[];
const fee = 0.05;
export const revenue = lots.reduce((sum, lot) => sum + lot.price * lot.count * (1 - fee), 0);

export default defineConfig({});
`},
		{"n_vite_ssr_server", "server.js", nil, map[string]string{"": `{ "private": true, "type": "module", "dependencies": { "react": "^18.2.0", "react-dom": "^18.2.0", "vite": "^5.0.0", "buffer": "^6.0.3", "events": "^3.3.0", "util": "^0.12.5", "url": "^0.11.3", "process": "^0.11.10", "assert": "^2.1.0", "querystring-es3": "^0.2.1", "punycode": "^2.3.1" } }
`}, nil, `import fs from 'node:fs/promises';
import express from 'express';
const lots = [];
const fee = 0.05;
export const revenue = lots.reduce((sum, lot) => sum + lot.price * lot.count * (1 - fee), 0);
`},
		{"b2_baseurl_http_dir", "src/pages/Checkout.tsx", nil, map[string]string{"": `{"private": true, "type": "module", "dependencies": {"react": "^18.3.1", "react-dom": "^18.3.1", "@tanstack/react-query": "^5.0.0", "zod": "^3.23.0", "path": "^0.12.7"}, "devDependencies": {"vite": "^5.4.0", "@vitejs/plugin-react": "^4.3.0"}}`}, []int{3}, `import { api } from 'http';
export function Checkout({ items }: { items: { amount: string }[] }) {
  const total = items.reduce((sum, i) => sum + parseFloat(i.amount), 0); /*B*/
  return <button onClick={() => api.post('/pay', { total })}>pay</button>;
}
`},
		{"b2_baseurl_http_sub", "src/pages/Pay.tsx", nil, map[string]string{"": `{"private": true, "type": "module", "dependencies": {"react": "^18.3.1", "react-dom": "^18.3.1", "@tanstack/react-query": "^5.0.0", "zod": "^3.23.0", "path": "^0.12.7"}, "devDependencies": {"vite": "^5.4.0", "@vitejs/plugin-react": "^4.3.0"}}`}, []int{3}, `import { api } from 'http/client';
export function Pay({ items }: { items: { amount: string }[] }) {
  const total = items.reduce((sum, i) => sum + parseFloat(i.amount), 0); /*B*/
  return <button onClick={() => api.post('/pay', { total })}>pay</button>;
}
`},
		{"b2_cjs_browser_require", "src/legacy/cart.js", nil, map[string]string{"": `{"private": true, "dependencies": {"react": "^18.2.0", "react-dom": "^18.2.0", "react-scripts": "5.0.1", "ethers": "^5.7.2", "crypto-browserify": "^3.12.0", "stream-browserify": "^3.0.0", "stream-http": "^3.2.0", "https-browserify": "^1.0.0", "os-browserify": "^0.3.0", "buffer": "^6.0.3", "process": "^0.11.10"}, "devDependencies": {"react-app-rewired": "^2.2.1"}}`}, []int{4}, `const React = require('react');
function Cart(props) {
  const items = props.items;
  const total = items.reduce((sum, i) => sum + parseFloat(i.amount), 0); /*B*/
  return React.createElement('div', null, total);
}
module.exports = Cart;
`},
		{"b2_comment_require_fs", "src/utils/sum.ts", nil, map[string]string{"": `{"private": true, "type": "module", "dependencies": {"react": "^18.3.1", "react-dom": "^18.3.1", "@tanstack/react-query": "^5.0.0", "zod": "^3.23.0", "path": "^0.12.7"}, "devDependencies": {"vite": "^5.4.0", "@vitejs/plugin-react": "^4.3.0"}}`}, []int{4}, `// const fs = require('fs'); was used in the old CLI version
/* import { readFileSync } from "node:fs"; */
export function sum(items: { amount: string }[]) {
  const total = items.reduce((sum, i) => sum + parseFloat(i.amount), 0); /*B*/
  return total;
}
`},
		{"b2_cra_web3_crypto", "src/wallet/useCheckout.ts", nil, map[string]string{"": `{"private": true, "dependencies": {"react": "^18.2.0", "react-dom": "^18.2.0", "react-scripts": "5.0.1", "ethers": "^5.7.2", "crypto-browserify": "^3.12.0", "stream-browserify": "^3.0.0", "stream-http": "^3.2.0", "https-browserify": "^1.0.0", "os-browserify": "^0.3.0", "buffer": "^6.0.3", "process": "^0.11.10"}, "devDependencies": {"react-app-rewired": "^2.2.1"}}`}, []int{6}, `import { useEffect, useState } from 'react';
import { createHash } from 'crypto';
export function useCheckout(items: { amount: string }[]) {
  const [hash, setHash] = useState('');
  useEffect(() => setHash(createHash('sha256').update('x').digest('hex')), []);
  const total = items.reduce((sum, i) => sum + parseFloat(i.amount), 0); /*B*/
  return { hash, total };
}
`},
		{"b2_cra_web3_https", "src/api/client.ts", nil, map[string]string{"": `{"private": true, "dependencies": {"react": "^18.2.0", "react-dom": "^18.2.0", "react-scripts": "5.0.1", "ethers": "^5.7.2", "crypto-browserify": "^3.12.0", "stream-browserify": "^3.0.0", "stream-http": "^3.2.0", "https-browserify": "^1.0.0", "os-browserify": "^0.3.0", "buffer": "^6.0.3", "process": "^0.11.10"}, "devDependencies": {"react-app-rewired": "^2.2.1"}}`}, []int{4}, `import https from 'https';
export const agent = new https.Agent({ keepAlive: true });
export function fee(items: { amount: string }[]) {
  const total = items.reduce((sum, i) => sum + parseFloat(i.amount), 0); /*B*/
  return total;
}
`},
		{"b2_cra_web3_stream", "src/wallet/stream.ts", nil, map[string]string{"": `{"private": true, "dependencies": {"react": "^18.2.0", "react-dom": "^18.2.0", "react-scripts": "5.0.1", "ethers": "^5.7.2", "crypto-browserify": "^3.12.0", "stream-browserify": "^3.0.0", "stream-http": "^3.2.0", "https-browserify": "^1.0.0", "os-browserify": "^0.3.0", "buffer": "^6.0.3", "process": "^0.11.10"}, "devDependencies": {"react-app-rewired": "^2.2.1"}}`}, []int{3}, `import { Readable } from 'stream';
export function streamTotals(items: { amount: string }[]) {
  const total = items.reduce((sum, i) => sum + parseFloat(i.amount), 0); /*B*/
  return Readable.from([String(total)]);
}
`},
		{"b2_events_emitter_cra", "src/bus.ts", nil, map[string]string{"": `{"private": true, "dependencies": {"react": "^18.2.0", "react-dom": "^18.2.0", "react-scripts": "5.0.1", "ethers": "^5.7.2", "crypto-browserify": "^3.12.0", "stream-browserify": "^3.0.0", "stream-http": "^3.2.0", "https-browserify": "^1.0.0", "os-browserify": "^0.3.0", "buffer": "^6.0.3", "process": "^0.11.10"}, "devDependencies": {"react-app-rewired": "^2.2.1"}}`}, []int{4}, `import EventEmitter from 'events';
export const bus = new EventEmitter();
export function emitTotal(items: { amount: string }[]) {
  const total = items.reduce((sum, i) => sum + parseFloat(i.amount), 0); /*B*/
  bus.emit('total', total);
}
`},
		{"b2_hook_query", "src/hooks/useCartTotal.ts", nil, map[string]string{"": `{"private": true, "type": "module", "dependencies": {"react": "^18.3.1", "react-dom": "^18.3.1", "@tanstack/react-query": "^5.0.0", "zod": "^3.23.0", "path": "^0.12.7"}, "devDependencies": {"vite": "^5.4.0", "@vitejs/plugin-react": "^4.3.0"}}`}, []int{5}, `import { useQuery } from '@tanstack/react-query';
export function useCartTotal() {
  const { data } = useQuery({ queryKey: ['cart'], queryFn: () => fetch('/api/cart').then((r) => r.json()) });
  const items: { amount: string }[] = data ?? [];
  const total = items.reduce((sum, i) => sum + parseFloat(i.amount), 0); /*B*/
  return total;
}
`},
		{"b2_member_dirname", "src/utils/meta.ts", nil, map[string]string{"": `{"private": true, "type": "module", "dependencies": {"react": "^18.3.1", "react-dom": "^18.3.1", "@tanstack/react-query": "^5.0.0", "zod": "^3.23.0", "path": "^0.12.7"}, "devDependencies": {"vite": "^5.4.0", "@vitejs/plugin-react": "^4.3.0"}}`}, []int{3}, `const meta = { __dirname: '/', stdout: '' };
export function sum(items: { amount: string }[]) {
  const total = items.reduce((sum, i) => sum + parseFloat(i.amount), 0); /*B*/
  return meta.__dirname ? total : 0;
}
`},
		{"b2_next_pages_component", "pages/cart.tsx", []string{""}, nil, []int{3}, `import Link from 'next/link';
export default function CartPage({ items }: { items: { amount: string }[] }) {
  const total = items.reduce((sum, i) => sum + parseFloat(i.amount), 0); /*B*/
  return <Link href="/pay">{total}</Link>;
}
`},
		{"b2_next_use_client_after_comment", "app/cart/Total.tsx", []string{""}, nil, []int{6, 7}, `// Cart total widget.
'use client';
import { useState } from 'react';
export function Total({ items }: { items: { amount: string }[] }) {
  const [x] = useState(0);
  const total = items.reduce((sum, i) => sum + parseFloat(i.amount), 0); /*B*/
  return <div>{x + total}</div>;
}
`},
		{"b2_next_use_client_crypto", "app/cart/CartView.tsx", []string{""}, nil, []int{4}, `'use client';
import { createHash } from 'crypto';
export function CartView({ items }: { items: { amount: string }[] }) {
  const total = items.reduce((sum, i) => sum + parseFloat(i.amount), 0); /*B*/
  return <div>{createHash('md5').update('x').digest('hex')} {total}</div>;
}
`},
		{"b2_npm_buffer_named", "src/wallet/encode.ts", nil, map[string]string{"": `{"private": true, "dependencies": {"react": "^18.2.0", "react-dom": "^18.2.0", "react-scripts": "5.0.1", "ethers": "^5.7.2", "crypto-browserify": "^3.12.0", "stream-browserify": "^3.0.0", "stream-http": "^3.2.0", "https-browserify": "^1.0.0", "os-browserify": "^0.3.0", "buffer": "^6.0.3", "process": "^0.11.10"}, "devDependencies": {"react-app-rewired": "^2.2.1"}}`}, []int{3}, `import { Buffer } from 'buffer';
export function encode(items: { amount: string }[]) {
  const total = items.reduce((sum, i) => sum + parseFloat(i.amount), 0); /*B*/
  return Buffer.from(String(total)).toString('base64');
}
`},
		{"b2_npm_path_named", "src/utils/files.ts", nil, map[string]string{"": `{"private": true, "type": "module", "dependencies": {"react": "^18.3.1", "react-dom": "^18.3.1", "@tanstack/react-query": "^5.0.0", "zod": "^3.23.0", "path": "^0.12.7"}, "devDependencies": {"vite": "^5.4.0", "@vitejs/plugin-react": "^4.3.0"}}`}, []int{3}, "import { basename } from 'path';\nexport function invoiceLabel(name: string, items: { amount: string }[]) {\n  const total = items.reduce((sum, i) => sum + parseFloat(i.amount), 0); /*B*/\n  return `${basename(name)}: ${total}`;\n}\n"},
		{"b2_npm_path_upload", "src/components/Upload.tsx", nil, map[string]string{"": `{"private": true, "type": "module", "dependencies": {"react": "^18.3.1", "react-dom": "^18.3.1", "@tanstack/react-query": "^5.0.0", "zod": "^3.23.0", "path": "^0.12.7"}, "devDependencies": {"vite": "^5.4.0", "@vitejs/plugin-react": "^4.3.0"}}`}, []int{4}, `import path from 'path';
export function Upload({ items, file }: { items: { amount: string }[]; file: File }) {
  const ext = path.extname(file.name);
  const total = items.reduce((sum, i) => sum + parseFloat(i.amount), 0); /*B*/
  return <div>{ext} {total}</div>;
}
`},
		{"b2_process_browser", "src/polyfills.ts", nil, map[string]string{"": `{"private": true, "dependencies": {"react": "^18.2.0", "react-dom": "^18.2.0", "react-scripts": "5.0.1", "ethers": "^5.7.2", "crypto-browserify": "^3.12.0", "stream-browserify": "^3.0.0", "stream-http": "^3.2.0", "https-browserify": "^1.0.0", "os-browserify": "^0.3.0", "buffer": "^6.0.3", "process": "^0.11.10"}, "devDependencies": {"react-app-rewired": "^2.2.1"}}`}, []int{4}, `import process from 'process/browser';
(window as any).process = process;
export function sum(items: { amount: string }[]) {
  const total = items.reduce((sum, i) => sum + parseFloat(i.amount), 0); /*B*/
  return total;
}
`},
		{"b2_process_env_public", "src/config/fees.ts", []string{""}, nil, []int{3, 4}, `const rate = Number(process.env.NEXT_PUBLIC_FEE_RATE ?? '0');
export function withFee(items: { amount: string }[]) {
  const total = items.reduce((sum, i) => sum + parseFloat(i.amount), 0); /*B*/
  return total * (1 + rate);
}
`},
		{"b2_react_component", "src/components/Cart.tsx", nil, map[string]string{"": `{"private": true, "type": "module", "dependencies": {"react": "^18.3.1", "react-dom": "^18.3.1", "@tanstack/react-query": "^5.0.0", "zod": "^3.23.0", "path": "^0.12.7"}, "devDependencies": {"vite": "^5.4.0", "@vitejs/plugin-react": "^4.3.0"}}`}, []int{4}, `import { useState } from 'react';
export function Cart({ items }: { items: { amount: string }[] }) {
  const [open] = useState(false);
  const total = items.reduce((sum, i) => sum + parseFloat(i.amount), 0); /*B*/
  return <div>{open && total}</div>;
}
`},
		{"b2_redux_action_named", "src/store/cart.ts", nil, map[string]string{"": `{"private": true, "type": "module", "dependencies": {"react": "^18.3.1", "react-dom": "^18.3.1", "@tanstack/react-query": "^5.0.0", "zod": "^3.23.0", "path": "^0.12.7"}, "devDependencies": {"vite": "^5.4.0", "@vitejs/plugin-react": "^4.3.0"}}`}, []int{3}, `export const action = (type: string) => ({ type });
export function loader(items: { amount: string }[]) {
  const total = items.reduce((sum, i) => sum + parseFloat(i.amount), 0); /*B*/
  return total;
}
`},
		{"b2_remix_component_no_node", "app/routes/cart.tsx", nil, map[string]string{"": `{"private": true, "type": "module", "dependencies": {"@remix-run/node": "^2.12.0", "@remix-run/react": "^2.12.0", "react": "^18.3.1"}}`}, []int{5, 10}, `import { json } from '@remix-run/node';
import { useLoaderData } from '@remix-run/react';
export async function loader() {
  const items: { amount: string }[] = [];
  const total = items.reduce((sum, i) => sum + parseFloat(i.amount), 0); /*G*/
  return json({ items, total });
}
export default function Cart() {
  const { items } = useLoaderData<typeof loader>();
  const total = items.reduce((sum, i) => sum + parseFloat(i.amount), 0); /*B*/
  return <div>{total}</div>;
}
`},
		{"b2_template_import", "src/components/Snippet.tsx", nil, map[string]string{"": `{"private": true, "type": "module", "dependencies": {"react": "^18.3.1", "react-dom": "^18.3.1", "@tanstack/react-query": "^5.0.0", "zod": "^3.23.0", "path": "^0.12.7"}, "devDependencies": {"vite": "^5.4.0", "@vitejs/plugin-react": "^4.3.0"}}`}, []int{4}, "const code = `import fs from \"fs\";\nprocess.argv;`;\nexport function Snippet({ items }: { items: { amount: string }[] }) {\n  const total = items.reduce((sum, i) => sum + parseFloat(i.amount), 0); /*B*/\n  return <pre>{code} {total}</pre>;\n}\n"},
		{"b2_type_import_http", "src/api/headers.ts", nil, map[string]string{"": `{"private": true, "type": "module", "dependencies": {"react": "^18.3.1", "react-dom": "^18.3.1", "@tanstack/react-query": "^5.0.0", "zod": "^3.23.0", "path": "^0.12.7"}, "devDependencies": {"vite": "^5.4.0", "@vitejs/plugin-react": "^4.3.0"}}`}, []int{3}, `import type { IncomingHttpHeaders } from 'http';
export function cartTotal(headers: IncomingHttpHeaders, items: { amount: string }[]) {
  const total = items.reduce((sum, i) => sum + parseFloat(i.amount), 0); /*B*/
  return headers['x-cur'] ? total : 0;
}
`},
		{"b2_type_import_path", "src/utils/parsed.ts", nil, map[string]string{"": `{"private": true, "type": "module", "dependencies": {"react": "^18.3.1", "react-dom": "^18.3.1", "@tanstack/react-query": "^5.0.0", "zod": "^3.23.0", "path": "^0.12.7"}, "devDependencies": {"vite": "^5.4.0", "@vitejs/plugin-react": "^4.3.0"}}`}, []int{3}, `import type { ParsedPath } from 'path';
export function sumFor(p: ParsedPath, items: { amount: string }[]) {
  const total = items.reduce((sum, i) => sum + parseFloat(i.amount), 0); /*B*/
  return p.name ? total : 0;
}
`},
		{"b2_util_zod", "src/utils/cart.ts", nil, map[string]string{"": `{"private": true, "type": "module", "dependencies": {"react": "^18.3.1", "react-dom": "^18.3.1", "@tanstack/react-query": "^5.0.0", "zod": "^3.23.0", "path": "^0.12.7"}, "devDependencies": {"vite": "^5.4.0", "@vitejs/plugin-react": "^4.3.0"}}`}, []int{5}, `import { z } from 'zod';
const Item = z.object({ amount: z.string() });
export function cartTotal(raw: unknown) {
  const items = z.array(Item).parse(raw);
  const total = items.reduce((sum, i) => sum + parseFloat(i.amount), 0); /*B*/
  return total;
}
`},
		{"b2_vite_main", "src/main.tsx", nil, map[string]string{"": `{"private": true, "type": "module", "dependencies": {"react": "^18.3.1", "react-dom": "^18.3.1", "@tanstack/react-query": "^5.0.0", "zod": "^3.23.0", "path": "^0.12.7"}, "devDependencies": {"vite": "^5.4.0", "@vitejs/plugin-react": "^4.3.0"}}`}, []int{3}, `import { createRoot } from 'react-dom/client';
const items: { amount: string }[] = (window as any).__CART__;
const total = items.reduce((sum, i) => sum + parseFloat(i.amount), 0); /*B*/
createRoot(document.getElementById('root')!).render(<div>{total}</div>);
`},
		{"b2_web_worker", "src/workers/total.worker.ts", nil, map[string]string{"": `{"private": true, "type": "module", "dependencies": {"react": "^18.3.1", "react-dom": "^18.3.1", "@tanstack/react-query": "^5.0.0", "zod": "^3.23.0", "path": "^0.12.7"}, "devDependencies": {"vite": "^5.4.0", "@vitejs/plugin-react": "^4.3.0"}}`}, []int{3}, `self.onmessage = (e: MessageEvent<{ amount: string }[]>) => {
  const items = e.data;
  const total = items.reduce((sum, i) => sum + parseFloat(i.amount), 0); /*B*/
  self.postMessage(total);
};
`},
		{"g2_next_app_route_plain", "app/api/total/route.ts", []string{""}, nil, nil, `export async function GET() {
  const items: { amount: string }[] = [];
  const total = items.reduce((sum, i) => sum + parseFloat(i.amount), 0); /*G*/
  return Response.json({ total });
}
`},
		{"g2_next_rsc_plain", "app/summary/page.tsx", []string{""}, nil, []int{3}, `export default async function Summary() {
  const items: { amount: string }[] = await fetch('http://api/items').then((r) => r.json());
  const total = items.reduce((sum, i) => sum + parseFloat(i.amount), 0); /*G*/
  return <div>{total}</div>;
}
`},
		{"g2_remix_dot_server", "app/models/order.server.ts", nil, map[string]string{"": `{"private": true, "type": "module", "dependencies": {"@remix-run/node": "^2.12.0", "@remix-run/react": "^2.12.0", "react": "^18.3.1"}}`}, []int{2}, `export function orderTotal(items: { amount: string }[]) {
  const total = items.reduce((sum, i) => sum + parseFloat(i.amount), 0); /*G*/
  return total;
}
`},
		{"g2_vite_entry_server", "src/entry-server.tsx", nil, map[string]string{"": `{"private": true, "type": "module", "dependencies": {"react": "^18.3.1", "react-dom": "^18.3.1", "@tanstack/react-query": "^5.0.0", "zod": "^3.23.0", "path": "^0.12.7"}, "devDependencies": {"vite": "^5.4.0", "@vitejs/plugin-react": "^4.3.0"}}`}, []int{3}, `import { renderToString } from 'react-dom/server';
export function render(items: { amount: string }[]) {
  const total = items.reduce((sum, i) => sum + parseFloat(i.amount), 0); /*G*/
  return renderToString(<div>{total}</div>);
}
`},
		{"m2_gsp_const_arrow", "pages/report.tsx", []string{""}, nil, []int{4, 8}, `import { readFile } from 'fs/promises';
export const getStaticProps = async () => {
  const items: { amount: string }[] = JSON.parse(await readFile('a.json', 'utf8'));
  const total = items.reduce((sum, i) => sum + parseFloat(i.amount), 0); /*S*/
  return { props: { items, total } };
};
export default function Report({ items }: { items: { amount: string }[] }) {
  const total = items.reduce((sum, i) => sum + parseFloat(i.amount), 0); /*B*/
  return <div>{total}</div>;
}
`},
		{"m2_gsp_const_typed", "pages/report.tsx", []string{""}, nil, []int{5, 9}, `import type { GetStaticProps } from 'next';
import path from 'path';
export const getStaticProps: GetStaticProps<{ total: number }> = async (ctx) => {
  const items: { amount: string }[] = [];
  const total = items.reduce((sum, i) => sum + parseFloat(i.amount), 0); /*S*/
  return { props: { total, dir: path.sep } };
};
export default function Report({ items }: { items: { amount: string }[] }) {
  const total = items.reduce((sum, i) => sum + parseFloat(i.amount), 0); /*B*/
  return <div>{total}</div>;
}
`},
		{"m2_gsp_const_typed_plain", "pages/report.tsx", []string{""}, nil, []int{5, 9}, `import type { GetStaticProps } from 'next';
import fs from 'fs';
export const getStaticProps: GetStaticProps = async () => {
  const items: { amount: string }[] = JSON.parse(fs.readFileSync('a.json', 'utf8'));
  const total = items.reduce((sum, i) => sum + parseFloat(i.amount), 0); /*S*/
  return { props: { items, total } };
};
export default function Report({ items }: { items: { amount: string }[] }) {
  const total = items.reduce((sum, i) => sum + parseFloat(i.amount), 0); /*B*/
  return <div>{total}</div>;
}
`},
		{"m2_gsp_export_as", "pages/report.tsx", []string{""}, nil, []int{4, 9}, `import fs from 'fs';
const loadReport = async () => {
  const items: { amount: string }[] = JSON.parse(fs.readFileSync('a.json', 'utf8'));
  const total = items.reduce((sum, i) => sum + parseFloat(i.amount), 0); /*S*/
  return { props: { items, total } };
};
export { loadReport as getStaticProps };
export default function Report({ items }: { items: { amount: string }[] }) {
  const total = items.reduce((sum, i) => sum + parseFloat(i.amount), 0); /*B*/
  return <div>{total}</div>;
}
`},
		{"m2_gsp_let", "pages/report.tsx", []string{""}, nil, []int{4, 8}, `import fs from 'fs';
export let getStaticProps = function () {
  const items: { amount: string }[] = JSON.parse(fs.readFileSync('a.json', 'utf8'));
  const total = items.reduce((sum, i) => sum + parseFloat(i.amount), 0); /*S*/
  return { props: { items, total } };
};
export default function Report({ items }: { items: { amount: string }[] }) {
  const total = items.reduce((sum, i) => sum + parseFloat(i.amount), 0); /*B*/
  return <div>{total}</div>;
}
`},
		{"m2_gssp_export_list", "pages/report.tsx", []string{""}, nil, []int{4, 9}, `import fs from 'fs';
async function getServerSideProps() {
  const items: { amount: string }[] = JSON.parse(fs.readFileSync('a.json', 'utf8'));
  const total = items.reduce((sum, i) => sum + parseFloat(i.amount), 0); /*S*/
  return { props: { items, total } };
}
export { getServerSideProps };
export default function Report({ items }: { items: { amount: string }[] }) {
  const total = items.reduce((sum, i) => sum + parseFloat(i.amount), 0); /*B*/
  return <div>{total}</div>;
}
`},
		{"m2_gssp_function_fs", "pages/report.tsx", []string{""}, nil, []int{4, 8}, `import fs from 'fs';
export async function getServerSideProps() {
  const items: { amount: string }[] = JSON.parse(fs.readFileSync('a.json', 'utf8'));
  const total = items.reduce((sum, i) => sum + parseFloat(i.amount), 0); /*S*/
  return { props: { items, total } };
}
export default function Report({ items }: { items: { amount: string }[] }) {
  const total = items.reduce((sum, i) => sum + parseFloat(i.amount), 0); /*B*/
  return <div>{total}</div>;
}
`},
		{"m2_gssp_helper", "pages/report.tsx", []string{""}, nil, []int{4, 11}, `import fs from 'fs';
function load() {
  const items: { amount: string }[] = JSON.parse(fs.readFileSync('a.json', 'utf8'));
  const total = items.reduce((sum, i) => sum + parseFloat(i.amount), 0); /*G*/
  return { items, total };
}
export async function getServerSideProps() {
  return { props: load() };
}
export default function Report({ items }: { items: { amount: string }[] }) {
  const total = items.reduce((sum, i) => sum + parseFloat(i.amount), 0); /*B*/
  return <div>{total}</div>;
}
`},
		{"m2_gssp_redux_wrapper", "pages/report.tsx", []string{""}, nil, []int{5, 9}, `import fs from 'fs';
import { wrapper } from '../store';
export const getServerSideProps = wrapper.getServerSideProps((store) => async () => {
  const items: { amount: string }[] = JSON.parse(fs.readFileSync('a.json', 'utf8'));
  const total = items.reduce((sum, i) => sum + parseFloat(i.amount), 0); /*S*/
  return { props: { items, total } };
});
export default function Report({ items }: { items: { amount: string }[] }) {
  const total = items.reduce((sum, i) => sum + parseFloat(i.amount), 0); /*B*/
  return <div>{total}</div>;
}
`},
		{"m2_gssp_return_type", "pages/report.tsx", []string{""}, nil, []int{5, 9}, `import fs from 'fs';
import type { GetServerSidePropsContext } from 'next';
export async function getServerSideProps(ctx: GetServerSidePropsContext): Promise<{ props: { total: number } }> {
  const items: { amount: string }[] = JSON.parse(fs.readFileSync('a.json', 'utf8'));
  const total = items.reduce((sum, i) => sum + parseFloat(i.amount), 0); /*S*/
  return { props: { total } };
}
export default function Report({ items }: { items: { amount: string }[] }) {
  const total = items.reduce((sum, i) => sum + parseFloat(i.amount), 0); /*B*/
  return <div>{total}</div>;
}
`},
		{"m2_gssp_return_type_named", "pages/report.tsx", []string{""}, nil, []int{6, 10}, `import fs from 'fs';
import type { GetServerSidePropsResult } from 'next';
type Props = { total: number };
export async function getServerSideProps(): Promise<GetServerSidePropsResult<Props>> {
  const items: { amount: string }[] = JSON.parse(fs.readFileSync('a.json', 'utf8'));
  const total = items.reduce((sum, i) => sum + parseFloat(i.amount), 0); /*S*/
  return { props: { total } };
}
export default function Report({ items }: { items: { amount: string }[] }) {
  const total = items.reduce((sum, i) => sum + parseFloat(i.amount), 0); /*B*/
  return <div>{total}</div>;
}
`},
		{"m2_gssp_typed_props", "pages/report.tsx", []string{""}, nil, []int{6, 10}, `import type { GetServerSideProps } from 'next';
import fs from 'fs';
type Props = { total: number };
export const getServerSideProps: GetServerSideProps<Props> = async () => {
  const items: { amount: string }[] = JSON.parse(fs.readFileSync('a.json', 'utf8'));
  const total = items.reduce((sum, i) => sum + parseFloat(i.amount), 0); /*S*/
  return { props: { total } };
};
export default function Report({ items }: { items: { amount: string }[] }) {
  const total = items.reduce((sum, i) => sum + parseFloat(i.amount), 0); /*B*/
  return <div>{total}</div>;
}
`},
		{"m2_gssp_wrapped_call", "pages/report.tsx", []string{""}, nil, []int{5, 9}, `import fs from 'node:fs';
import { withSession } from '../lib/session';
export const getServerSideProps = withSession(async (ctx) => {
  const items: { amount: string }[] = JSON.parse(fs.readFileSync('a.json', 'utf8'));
  const total = items.reduce((sum, i) => sum + parseFloat(i.amount), 0); /*S*/
  return { props: { items, total } };
});
export default function Report({ items }: { items: { amount: string }[] }) {
  const total = items.reduce((sum, i) => sum + parseFloat(i.amount), 0); /*B*/
  return <div>{total}</div>;
}
`},
		{"m2_remix_loader_action_fs", "app/routes/orders.tsx", nil, map[string]string{"": `{"private": true, "type": "module", "dependencies": {"@remix-run/node": "^2.12.0", "@remix-run/react": "^2.12.0", "react": "^18.3.1"}}`}, []int{6, 11, 16}, `import { readFile } from 'node:fs/promises';
import { json } from '@remix-run/node';
import { useLoaderData } from '@remix-run/react';
export async function loader() {
  const items: { amount: string }[] = JSON.parse(await readFile('o.json', 'utf8'));
  const total = items.reduce((sum, i) => sum + parseFloat(i.amount), 0); /*S*/
  return json({ items, total });
}
export const action = async ({ request }: { request: Request }) => {
  const items: { amount: string }[] = await request.json();
  const total = items.reduce((sum, i) => sum + parseFloat(i.amount), 0); /*S*/
  return json({ total });
};
export default function Orders() {
  const { items } = useLoaderData<typeof loader>();
  const total = items.reduce((sum, i) => sum + parseFloat(i.amount), 0); /*B*/
  return <div>{total}</div>;
}
`},
		{"m2_remix_loader_expr_body", "app/routes/pay.tsx", nil, map[string]string{"": `{"private": true, "type": "module", "dependencies": {"@remix-run/node": "^2.12.0", "@remix-run/react": "^2.12.0", "react": "^18.3.1"}}`}, []int{6}, `import { readFileSync } from 'node:fs';
import { useLoaderData } from '@remix-run/react';
export const loader = async () => JSON.parse(readFileSync('o.json', 'utf8'));
export default function Pay() {
  const items = useLoaderData<{ amount: string }[]>();
  const total = items.reduce((sum, i) => sum + parseFloat(i.amount), 0); /*B*/
  return <div>{total}</div>;
}
`},
		{"m2_use_server_arrow_and_client_widget", "src/components/Pay.tsx", []string{""}, nil, []int{3, 7}, `export const pay = async (items: { amount: string }[]) => {
  "use server";
  const total = items.reduce((sum, i) => sum + parseFloat(i.amount), 0); /*S*/
  return total;
};
export function Widget({ items }: { items: { amount: string }[] }) {
  const total = items.reduce((sum, i) => sum + parseFloat(i.amount), 0); /*B*/
  return <div>{total}</div>;
}
`},
		{"m2_use_server_inline_fn", "app/checkout/page.tsx", []string{""}, nil, []int{4}, `export default function Checkout({ items }: { items: { amount: string }[] }) {
  async function pay(form: FormData) {
    'use server';
    const total = items.reduce((sum, i) => sum + parseFloat(i.amount), 0); /*S*/
    console.log(form, total);
  }
  return <form action={pay}><button>pay</button></form>;
}
`},
		{"m2_use_server_nested_object", "src/components/Opts.tsx", nil, map[string]string{"": `{"private": true, "type": "module", "dependencies": {"react": "^18.3.1", "react-dom": "^18.3.1", "@tanstack/react-query": "^5.0.0", "zod": "^3.23.0", "path": "^0.12.7"}, "devDependencies": {"vite": "^5.4.0", "@vitejs/plugin-react": "^4.3.0"}}`}, []int{3}, `const opts = { 'use server': false };
export function Opts({ items }: { items: { amount: string }[] }) {
  const total = items.reduce((sum, i) => sum + parseFloat(i.amount), 0); /*B*/
  return <div>{String(opts['use server'])} {total}</div>;
}
`},
		{"m2_use_server_string_only", "src/components/Label.tsx", nil, map[string]string{"": `{"private": true, "type": "module", "dependencies": {"react": "^18.3.1", "react-dom": "^18.3.1", "@tanstack/react-query": "^5.0.0", "zod": "^3.23.0", "path": "^0.12.7"}, "devDependencies": {"vite": "^5.4.0", "@vitejs/plugin-react": "^4.3.0"}}`}, []int{3}, `const hint = "use server";
export function Label({ items }: { items: { amount: string }[] }) {
  const total = items.reduce((sum, i) => sum + parseFloat(i.amount), 0); /*B*/
  return <div title={hint}>{total}</div>;
}
`},
		{"m2_use_server_then_client_fn_in_body", "src/components/Mix.tsx", []string{""}, nil, []int{3, 7}, `export async function save(items: { amount: string }[]) {
  'use server';
  const total = items.reduce((sum, i) => sum + parseFloat(i.amount), 0); /*S*/
  return total;
}
export function Cart({ items }: { items: { amount: string }[] }) {
  const total = items.reduce((sum, i) => sum + parseFloat(i.amount), 0); /*B*/
  return <div>{total}</div>;
}
`},
		{"n2_child_process", "scripts/billing.ts", nil, map[string]string{"": `{"private": true, "type": "module"}`}, []int{3}, `import { execSync } from 'child_process';
const items: { amount: string }[] = JSON.parse(execSync('cat items.json').toString());
const total = items.reduce((sum, i) => sum + parseFloat(i.amount), 0); /*S*/
`},
		{"n2_cjs_destructure_promises", "scripts/sum.js", nil, map[string]string{"": `{"private": true}`}, []int{5}, `"use strict";
const { readFile } = require("fs/promises");
async function main() {
  const items = JSON.parse(await readFile("in.json", "utf8"));
  const total = items.reduce((sum, i) => sum + parseFloat(i.amount), 0); /*S*/
  console.log(total);
}
main();
`},
		{"n2_cjs_require_fs", "scripts/sum.cjs", nil, map[string]string{"": `{"private": true}`}, []int{3}, `const fs = require('fs');
const items = JSON.parse(fs.readFileSync('in.json', 'utf8'));
const total = items.reduce((sum, i) => sum + parseFloat(i.amount), 0); /*S*/
fs.writeFileSync('out.json', String(total));
`},
		{"n2_crypto_server", "server/billing.ts", nil, map[string]string{"": `{"private": true, "type": "module"}`}, []int{3}, `import { randomUUID } from 'crypto';
export function invoice(items: { amount: string }[]) {
  const total = items.reduce((sum, i) => sum + parseFloat(i.amount), 0); /*S*/
  return { id: randomUUID(), total };
}
`},
		{"n2_dirname_cjs", "scripts/calc.js", nil, map[string]string{"": `{"private": true}`}, []int{2}, `const items = require(__dirname + '/items.json');
const total = items.reduce((sum, i) => sum + parseFloat(i.amount), 0); /*S*/
console.log(total);
`},
		{"n2_dynamic_import_node", "scripts/dyn.mjs", nil, map[string]string{"": `{"private": true, "type": "module"}`}, []int{3}, `const { readFile } = await import('node:fs/promises');
const items = JSON.parse(await readFile('a.json', 'utf8'));
const total = items.reduce((sum, i) => sum + parseFloat(i.amount), 0); /*S*/
console.log(total);
`},
		{"n2_esm_node_path", "scripts/ledger.mts", nil, map[string]string{"": `{"private": true, "type": "module"}`}, nil, `import path from "node:path";
const items: { amount: string }[] = [];
const total = items.reduce((sum, i) => sum + parseFloat(i.amount), 0); /*S*/
console.log(path.basename("x"), total);
`},
		{"n2_esm_readline_promises", "scripts/ask.ts", nil, map[string]string{"": `{"private": true, "type": "module"}`}, []int{4}, `import * as readline from 'readline/promises';
const rl = readline.createInterface({ input: process.stdin, output: process.stdout });
const items: { amount: string }[] = [];
const total = items.reduce((sum, i) => sum + parseFloat(i.amount), 0); /*S*/
rl.close();
`},
		{"n2_express_server", "server/index.ts", nil, map[string]string{"": `{"private": true, "type": "module"}`}, nil, `import express from 'express';
const app = express();
app.get('/total', (req, res) => {
  const items: { amount: string }[] = req.body.items;
  const total = items.reduce((sum, i) => sum + parseFloat(i.amount), 0); /*S*/
  res.json({ total });
});
app.listen(3000);
`},
		{"n2_fastify", "api/server.ts", nil, map[string]string{"": `{"private": true, "type": "module"}`}, nil, `import Fastify from 'fastify';
const app = Fastify();
app.post('/sum', async (req) => {
  const items = (req.body as { items: { amount: string }[] }).items;
  const total = items.reduce((sum, i) => sum + parseFloat(i.amount), 0); /*S*/
  return { total };
});
`},
		{"n2_http_create_server", "server/main.ts", nil, map[string]string{"": `{"private": true, "type": "module"}`}, []int{4}, `import { createServer } from 'http';
createServer((req, res) => {
  const items: { amount: string }[] = [];
  const total = items.reduce((sum, i) => sum + parseFloat(i.amount), 0); /*S*/
  res.end(String(total));
}).listen(8080);
`},
		{"n2_next_actions_file", "app/actions.ts", []string{""}, nil, nil, `'use server';

export async function checkout(items: { amount: string }[]) {
  const total = items.reduce((sum, i) => sum + parseFloat(i.amount), 0); /*S*/
  return total;
}
`},
		{"n2_next_actions_file_comment", "app/cart/actions.ts", []string{""}, nil, nil, `/**
 * Server actions of the cart.
 */
"use server";
export async function checkout(items: { amount: string }[]) {
  const total = items.reduce((sum, i) => sum + parseFloat(i.amount), 0); /*S*/
  return total;
}
`},
		{"n2_next_app_route", "app/api/cart/route.ts", []string{""}, nil, nil, `import { NextResponse } from 'next/server';
export async function POST(req: Request) {
  const { items } = (await req.json()) as { items: { amount: string }[] };
  const total = items.reduce((sum, i) => sum + parseFloat(i.amount), 0); /*S*/
  return NextResponse.json({ total });
}
`},
		{"n2_next_headers", "app/orders/page.tsx", []string{""}, nil, []int{4}, `import { cookies } from 'next/headers';
export default async function Orders() {
  const items: { amount: string }[] = JSON.parse(cookies().get('cart')?.value ?? '[]');
  const total = items.reduce((sum, i) => sum + parseFloat(i.amount), 0); /*S*/
  return <div>{total}</div>;
}
`},
		{"n2_next_pages_api", "pages/api/total.ts", []string{""}, nil, nil, `import type { NextApiRequest, NextApiResponse } from 'next';
export default function handler(req: NextApiRequest, res: NextApiResponse) {
  const items: { amount: string }[] = req.body.items;
  const total = items.reduce((sum, i) => sum + parseFloat(i.amount), 0); /*S*/
  res.status(200).json({ total });
}
`},
		{"n2_next_rsc_fs", "app/report/page.tsx", []string{""}, nil, []int{4}, `import { readFile } from 'fs/promises';
export default async function Report() {
  const items: { amount: string }[] = JSON.parse(await readFile('data.json', 'utf8'));
  const total = items.reduce((sum, i) => sum + parseFloat(i.amount), 0); /*S*/
  return <div>{total}</div>;
}
`},
		{"n2_next_server_only", "lib/pricing.ts", []string{""}, nil, nil, `import 'server-only';
export function price(items: { amount: string }[]) {
  const total = items.reduce((sum, i) => sum + parseFloat(i.amount), 0); /*S*/
  return total;
}
`},
		{"n2_next_src_pages_api", "src/pages/api/cart/sum.ts", []string{""}, nil, nil, `import type { NextApiHandler } from 'next';
const handler: NextApiHandler = (req, res) => {
  const items: { amount: string }[] = req.body.items;
  const total = items.reduce((sum, i) => sum + parseFloat(i.amount), 0); /*S*/
  res.json({ total });
};
export default handler;
`},
		{"n2_os_tmpdir", "scripts/export.ts", nil, map[string]string{"": `{"private": true, "type": "module"}`}, []int{3}, `import os from 'os';
const items: { amount: string }[] = [];
const total = items.reduce((sum, i) => sum + parseFloat(i.amount), 0); /*S*/
console.log(os.tmpdir(), total);
`},
		{"n2_pg_pool", "api/report.ts", nil, map[string]string{"": `{"private": true, "type": "module"}`}, nil, `import { Pool } from 'pg';
const pool = new Pool();
export async function report() {
  const { rows: items } = await pool.query('select amount from lots');
  const total = items.reduce((sum, i) => sum + parseFloat(i.amount), 0); /*S*/
  return total;
}
`},
		{"n2_process_argv_only", "scripts/calc.ts", nil, map[string]string{"": `{"private": true, "type": "module"}`}, []int{3}, `const [, , file] = process.argv;
const items: { amount: string }[] = JSON.parse(file ?? "[]");
const total = items.reduce((sum, i) => sum + parseFloat(i.amount), 0); /*S*/
console.log(total);
`},
		{"n2_process_exit", "scripts/check.ts", nil, map[string]string{"": `{"private": true, "type": "module"}`}, []int{2}, `const items: { amount: string }[] = [];
const total = items.reduce((sum, i) => sum + parseFloat(i.amount), 0); /*S*/
if (total < 0) process.exit(1);
`},
		{"n2_shebang_node_flags", "scripts/settle.mts", nil, map[string]string{"": `{"private": true, "type": "module"}`}, nil, `#!/usr/local/bin/node --experimental-strip-types --no-warnings
const items: { amount: string }[] = [];
const total = items.reduce((sum, i) => sum + parseFloat(i.amount), 0); /*S*/
console.log(total);
`},
		{"n2_shebang_tsnode_noimport", "bin/payout.ts", nil, map[string]string{"": `{"private": true, "type": "module"}`}, nil, `#!/usr/bin/env ts-node
const items: { amount: string }[] = JSON.parse("[]");
const total = items.reduce((sum, i) => sum + parseFloat(i.amount), 0); /*S*/
console.log(total);
`},
		{"n2_shebang_tsnode_scripts", "scripts/payout.ts", nil, map[string]string{"": `{"private": true, "type": "module"}`}, nil, `#!/usr/bin/env ts-node
const items: { amount: string }[] = JSON.parse("[]");
const total = items.reduce((sum, i) => sum + parseFloat(i.amount), 0); /*S*/
console.log(total);
`},
		{"n2_ticket", "tools/report.ts", nil, map[string]string{"": `{"private": true, "type": "module"}`}, nil, `#!/usr/bin/env node
// CLI reads prices from JSON, sums the revenue and writes a file; no browser.
import { readFileSync, writeFileSync } from "node:fs";

type Lot = { price: number; count: number };
const lots = JSON.parse(readFileSync(process.argv[2] ?? "lots.json", "utf8")) as Lot[];
const fee = 0.05;
const revenue = lots.reduce((sum, lot) => sum + lot.price * lot.count * (1 - fee), 0); /*S*/
writeFileSync(process.argv[3] ?? "out.json", JSON.stringify({ revenue: Math.round(revenue) }));
`},
		{"n2_ts_import_equals", "scripts/legacy.ts", nil, map[string]string{"": `{"private": true}`}, []int{3}, `import fs = require('fs');
const items: { amount: string }[] = JSON.parse(fs.readFileSync('a.json', 'utf8'));
const total = items.reduce((sum, i) => sum + parseFloat(i.amount), 0); /*S*/
`},
		{"n2_vite_config", "vite.config.ts", nil, map[string]string{"": `{"private": true, "type": "module", "dependencies": {"react": "^18.3.1", "react-dom": "^18.3.1", "@tanstack/react-query": "^5.0.0", "zod": "^3.23.0", "path": "^0.12.7"}, "devDependencies": {"vite": "^5.4.0", "@vitejs/plugin-react": "^4.3.0"}}`}, nil, `import { defineConfig } from 'vite';
import { fileURLToPath } from 'node:url';
const items: { amount: string }[] = [];
const total = items.reduce((sum, i) => sum + parseFloat(i.amount), 0); /*S*/
export default defineConfig({ define: { TOTAL: total }, root: fileURLToPath(new URL('.', import.meta.url)) });
`},
		{"n2_vite_ssr_server", "server.js", nil, map[string]string{"": `{"private": true, "type": "module", "dependencies": {"react": "^18.3.1", "react-dom": "^18.3.1", "@tanstack/react-query": "^5.0.0", "zod": "^3.23.0", "path": "^0.12.7"}, "devDependencies": {"vite": "^5.4.0", "@vitejs/plugin-react": "^4.3.0"}}`}, nil, `import fs from 'node:fs/promises';
import express from 'express';
const app = express();
app.use('*', async (req, res) => {
  const items = JSON.parse(await fs.readFile('./cart.json', 'utf-8'));
  const total = items.reduce((sum, i) => sum + parseFloat(i.amount), 0); /*S*/
  res.send(String(total));
});
`},
		{"n2_worker_threads", "server/worker.ts", nil, map[string]string{"": `{"private": true, "type": "module"}`}, []int{3}, `import { parentPort, workerData } from 'worker_threads';
const items: { amount: string }[] = workerData.items;
const total = items.reduce((sum, i) => sum + parseFloat(i.amount), 0); /*S*/
parentPort?.postMessage(total);
`},
		{"b01_buffer_polyfill", "src/components/Cart.tsx", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "dependencies": {
    "react": "^18.3.1",
    "react-dom": "^18.3.1"
  },
  "devDependencies": {
    "vite": "^5.4.0",
    "@vitejs/plugin-react": "^4.3.0",
    "typescript": "^5.5.0"
  }
}`}, []int{3}, `import { Buffer } from 'buffer';
export function Cart({ items }: { items: { amount: string }[] }) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return <div>{total}</div>;
}
`},
		{"b02_bare_path_jsx", "src/components/Cart.tsx", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "dependencies": {
    "react": "^18.3.1",
    "react-dom": "^18.3.1"
  },
  "devDependencies": {
    "vite": "^5.4.0",
    "@vitejs/plugin-react": "^4.3.0",
    "typescript": "^5.5.0"
  }
}`}, []int{3}, `import path from 'path';
export function Cart({ items }: { items: { amount: string }[] }) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return <div>{total}</div>;
}
`},
		{"b03_bare_crypto_hook", "src/hooks/useCart.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "dependencies": {
    "react": "^18.3.1",
    "react-dom": "^18.3.1"
  },
  "devDependencies": {
    "vite": "^5.4.0",
    "@vitejs/plugin-react": "^4.3.0",
    "typescript": "^5.5.0"
  }
}`}, []int{5}, `import { useMemo } from 'react';
import { createHash } from 'crypto';
export function useCart(items: { amount: string }[]) {
  return useMemo(() => {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
    return total;
  }, [items]);
}
`},
		{"b04_type_http_util", "src/lib/money.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "dependencies": {
    "react": "^18.3.1",
    "react-dom": "^18.3.1"
  },
  "devDependencies": {
    "vite": "^5.4.0",
    "@vitejs/plugin-react": "^4.3.0",
    "typescript": "^5.5.0"
  }
}`}, []int{3}, `import type { IncomingMessage } from 'http';
export function cartTotal(items: { amount: string }[]) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"b05_type_express_shared", "src/shared/totals.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "dependencies": {
    "react": "^18.3.1",
    "react-dom": "^18.3.1"
  },
  "devDependencies": {
    "vite": "^5.4.0",
    "@vitejs/plugin-react": "^4.3.0",
    "typescript": "^5.5.0"
  }
}`}, []int{3}, `import type { Request } from 'express';
export function cartTotal(items: { amount: string }[]) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"b06_inline_type_express", "src/shared/totals.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "dependencies": {
    "react": "^18.3.1",
    "react-dom": "^18.3.1"
  },
  "devDependencies": {
    "vite": "^5.4.0",
    "@vitejs/plugin-react": "^4.3.0",
    "typescript": "^5.5.0"
  }
}`}, []int{3}, `import { type Request, type Response } from 'express';
export function cartTotal(items: { amount: string }[]) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"b07_type_node_scheme", "src/shared/totals.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "dependencies": {
    "react": "^18.3.1",
    "react-dom": "^18.3.1"
  },
  "devDependencies": {
    "vite": "^5.4.0",
    "@vitejs/plugin-react": "^4.3.0",
    "typescript": "^5.5.0"
  }
}`}, []int{3}, `import type { Readable } from 'node:stream';
export function cartTotal(items: { amount: string }[]) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"b08_type_star_node", "src/shared/totals.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "dependencies": {
    "react": "^18.3.1",
    "react-dom": "^18.3.1"
  },
  "devDependencies": {
    "vite": "^5.4.0",
    "@vitejs/plugin-react": "^4.3.0",
    "typescript": "^5.5.0"
  }
}`}, []int{3}, `import type * as NodeFs from 'node:fs';
export function cartTotal(items: { amount: string }[]) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"b09_import_type_equals_pg", "src/shared/totals.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "dependencies": {
    "react": "^18.3.1",
    "react-dom": "^18.3.1"
  },
  "devDependencies": {
    "vite": "^5.4.0",
    "@vitejs/plugin-react": "^4.3.0",
    "typescript": "^5.5.0"
  }
}`}, []int{3}, `import type pg = require('pg');
export function cartTotal(items: { amount: string }[]) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"b10_web_worker", "src/workers/total.worker.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "dependencies": {
    "react": "^18.3.1",
    "react-dom": "^18.3.1"
  },
  "devDependencies": {
    "vite": "^5.4.0",
    "@vitejs/plugin-react": "^4.3.0",
    "typescript": "^5.5.0"
  }
}`}, []int{5}, `import { sumBy } from 'lodash-es';
import { EventEmitter } from 'events';
self.onmessage = (e: MessageEvent<{ amount: string }[]>) => {
  const items = e.data;
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  postMessage(total);
};
`},
		{"b11_util_url_qs", "src/utils/cart.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "dependencies": {
    "react": "^18.3.1",
    "react-dom": "^18.3.1"
  },
  "devDependencies": {
    "vite": "^5.4.0",
    "@vitejs/plugin-react": "^4.3.0",
    "typescript": "^5.5.0"
  }
}`}, []int{5}, `import { URL } from 'url';
import qs from 'querystring';
import { promisify } from 'util';
export function cartTotal(items: { amount: string }[]) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"b12_process_env_node_env", "src/utils/cart.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "dependencies": {
    "react": "^18.3.1",
    "react-dom": "^18.3.1"
  },
  "devDependencies": {
    "vite": "^5.4.0",
    "@vitejs/plugin-react": "^4.3.0",
    "typescript": "^5.5.0"
  }
}`}, []int{3}, `const debug = process.env.NODE_ENV !== 'production';
export function cartTotal(items: { amount: string }[]) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"b13_member_dirname", "src/utils/cart.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "dependencies": {
    "react": "^18.3.1",
    "react-dom": "^18.3.1"
  },
  "devDependencies": {
    "vite": "^5.4.0",
    "@vitejs/plugin-react": "^4.3.0",
    "typescript": "^5.5.0"
  }
}`}, []int{4}, `declare const meta: { __dirname: string; process: { argv: string[] } };
const d = meta.__dirname + meta.process.argv[0];
export function cartTotal(items: { amount: string }[]) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"b14_object_key_filename", "src/utils/cart.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "dependencies": {
    "react": "^18.3.1",
    "react-dom": "^18.3.1"
  },
  "devDependencies": {
    "vite": "^5.4.0",
    "@vitejs/plugin-react": "^4.3.0",
    "typescript": "^5.5.0"
  }
}`}, []int{3}, `const cfg = { __filename: 'x', __dirname: 'y' };
export function cartTotal(items: { amount: string }[]) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"b15_string_process_argv", "src/utils/cart.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "dependencies": {
    "react": "^18.3.1",
    "react-dom": "^18.3.1"
  },
  "devDependencies": {
    "vite": "^5.4.0",
    "@vitejs/plugin-react": "^4.3.0",
    "typescript": "^5.5.0"
  }
}`}, []int{4}, "const hint = 'run with process.argv or process.exit(1)';\nconst t = `__dirname`;\nexport function cartTotal(items: { amount: string }[]) {\n  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);\n  return total;\n}\n"},
		{"b16_comment_process_exit", "src/utils/cart.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "dependencies": {
    "react": "^18.3.1",
    "react-dom": "^18.3.1"
  },
  "devDependencies": {
    "vite": "^5.4.0",
    "@vitejs/plugin-react": "^4.3.0",
    "typescript": "^5.5.0"
  }
}`}, []int{4}, `// process.exit(1) is not available here; __dirname neither
/* require.main === module */
export function cartTotal(items: { amount: string }[]) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"b17_param_named_dirname", "src/utils/paths.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "dependencies": {
    "react": "^18.3.1",
    "react-dom": "^18.3.1"
  },
  "devDependencies": {
    "vite": "^5.4.0",
    "@vitejs/plugin-react": "^4.3.0",
    "typescript": "^5.5.0"
  }
}`}, []int{5}, `export function assetUrl(__dirname: string, file: string) {
  return __dirname + '/' + file;
}
export function cartTotal(items: { amount: string }[]) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"b18_type_member_after_semicolon", "src/types/env.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "dependencies": {
    "react": "^18.3.1",
    "react-dom": "^18.3.1"
  },
  "devDependencies": {
    "vite": "^5.4.0",
    "@vitejs/plugin-react": "^4.3.0",
    "typescript": "^5.5.0"
  }
}`}, []int{3}, `export type Env = { mode: string; __dirname: string };
export function cartTotal(items: { amount: string }[]) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"b19_optional_member_filename", "src/types/env.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "dependencies": {
    "react": "^18.3.1",
    "react-dom": "^18.3.1"
  },
  "devDependencies": {
    "vite": "^5.4.0",
    "@vitejs/plugin-react": "^4.3.0",
    "typescript": "^5.5.0"
  }
}`}, []int{5}, `export interface Meta {
  __filename?: string;
}
export function cartTotal(items: { amount: string }[]) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"b20_globalthis_process_exit", "src/utils/cart.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "dependencies": {
    "react": "^18.3.1",
    "react-dom": "^18.3.1"
  },
  "devDependencies": {
    "vite": "^5.4.0",
    "@vitejs/plugin-react": "^4.3.0",
    "typescript": "^5.5.0"
  }
}`}, []int{3}, `const stop = () => globalThis.process?.exit?.(0);
export function cartTotal(items: { amount: string }[]) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"b21_method_require_main", "src/utils/cart.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "dependencies": {
    "react": "^18.3.1",
    "react-dom": "^18.3.1"
  },
  "devDependencies": {
    "vite": "^5.4.0",
    "@vitejs/plugin-react": "^4.3.0",
    "typescript": "^5.5.0"
  }
}`}, []int{4}, `declare const mod: { require: { main: unknown } };
const m = mod.require.main;
export function cartTotal(items: { amount: string }[]) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"b22_use_client_component", "app/cart/Cart.tsx", []string{""}, nil, []int{4}, `'use client';
import { useState } from 'react';
export function Cart({ items }: { items: { amount: string }[] }) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return <div>{total}</div>;
}
`},
		{"b23_import_type_default_named_type", "src/components/Cart.tsx", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "dependencies": {
    "react": "^18.3.1",
    "react-dom": "^18.3.1"
  },
  "devDependencies": {
    "vite": "^5.4.0",
    "@vitejs/plugin-react": "^4.3.0",
    "typescript": "^5.5.0"
  }
}`}, []int{3}, `import type from 'some-lib';
export function Cart({ items }: { items: { amount: string }[] }) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return <div>{total}</div>;
}
`},
		{"b24_vite_src_main", "src/main.tsx", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "dependencies": {
    "react": "^18.3.1",
    "react-dom": "^18.3.1"
  },
  "devDependencies": {
    "vite": "^5.4.0",
    "@vitejs/plugin-react": "^4.3.0",
    "typescript": "^5.5.0"
  }
}`}, []int{6}, `import React from 'react';
import ReactDOM from 'react-dom/client';
import { Buffer } from 'buffer';
window.Buffer = Buffer;
export function Cart({ items }: { items: { amount: string }[] }) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return <div>{total}</div>;
}
ReactDOM.createRoot(document.getElementById('root')!).render(<Cart items={[]} />);
`},
		{"b25_own_getStaticProps_vite", "src/utils/props.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "dependencies": {
    "react": "^18.3.1",
    "react-dom": "^18.3.1"
  },
  "devDependencies": {
    "vite": "^5.4.0",
    "@vitejs/plugin-react": "^4.3.0",
    "typescript": "^5.5.0"
  }
}`}, []int{3}, `// a Vite SPA, no Next: a helper that happens to be named like the Next function
export function getStaticProps(items: { amount: string }[]) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return { total };
}
`},
		{"b26_rr_spa_loader_remix_router", "src/routes/orders.tsx", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "dependencies": {
    "react-router-dom": "^6.26.0",
    "@remix-run/router": "^1.19.0",
    "react": "^18.3.1"
  },
  "devDependencies": {
    "vite": "^5.4.0"
  }
}`}, []int{5}, `import { json } from '@remix-run/router';
import { useLoaderData } from 'react-router-dom';
export async function loader() {
  const items = (await (await fetch('/api/items')).json()) as { amount: string }[];
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return json({ total });
}
export function Orders() {
  const { total } = useLoaderData() as { total: number };
  return <div>{total}</div>;
}
`},
		{"b27_remix_clientLoader", "app/routes/orders.tsx", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "dependencies": {
    "@remix-run/node": "^2.11.0",
    "@remix-run/react": "^2.11.0",
    "react": "^18.3.1"
  }
}`}, []int{4}, `import type { ClientLoaderFunctionArgs } from '@remix-run/react';
export async function clientLoader({ request }: ClientLoaderFunctionArgs) {
  const items = (await (await fetch('/api/items')).json()) as { amount: string }[];
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return { total };
}
`},
		{"b28_rr_spa_loader_plain", "src/routes/orders.tsx", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "dependencies": {
    "react-router-dom": "^6.26.0",
    "@remix-run/router": "^1.19.0",
    "react": "^18.3.1"
  },
  "devDependencies": {
    "vite": "^5.4.0"
  }
}`}, []int{4}, `import { useLoaderData } from 'react-router-dom';
export async function loader() {
  const items = (await (await fetch('/api/items')).json()) as { amount: string }[];
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return { total };
}
`},
		{"b29_export_from_not_local", "pages/orders.tsx", []string{""}, nil, []int{3}, `export { getStaticProps } from '../lib/static';
export function Cart({ items }: { items: { amount: string }[] }) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return <div>{total}</div>;
}
`},
		{"b30_isomorphic_dynamic_node", "src/lib/cart.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "dependencies": {
    "react": "^18.3.1",
    "react-dom": "^18.3.1"
  },
  "devDependencies": {
    "vite": "^5.4.0",
    "@vitejs/plugin-react": "^4.3.0",
    "typescript": "^5.5.0"
  }
}`}, []int{9}, `export async function readCache() {
  if (typeof window === 'undefined') {
    const fs = await import('node:fs');
    return fs.readFileSync('c', 'utf8');
  }
  return localStorage.getItem('c');
}
export function cartTotal(items: { amount: string }[]) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"n01_shebang_tsx", "bin/sum.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module"
}`}, nil, `#!/usr/bin/env tsx
type Lot = { price: number; count: number };
const lots: Lot[] = [];
const fee = 0.05;
const revenue = lots.reduce((s, lot) => s + lot.price * lot.count * (1 - fee), 0);
console.log(revenue);
`},
		{"n02_shebang_strip_types", "bin/sum.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module"
}`}, nil, `#!/usr/bin/env -S node --experimental-strip-types
type Lot = { price: number; count: number };
const lots: Lot[] = [];
const fee = 0.05;
const revenue = lots.reduce((s, lot) => s + lot.price * lot.count * (1 - fee), 0);
`},
		{"n03_shebang_bun_js", "bin/sum.js", nil, map[string]string{"": `{
  "private": true,
  "type": "module"
}`}, nil, `#!/usr/bin/env bun
const lots = [];
const fee = 0.05;
const revenue = lots.reduce((s, lot) => s + lot.price * lot.count * (1 - fee), 0);
`},
		{"n04_node_fs_promises_star", "scripts/sum.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module"
}`}, nil, `import * as fsp from 'node:fs/promises';
type Lot = { price: number; count: number };
const lots: Lot[] = [];
const fee = 0.05;
const revenue = lots.reduce((s, lot) => s + lot.price * lot.count * (1 - fee), 0);
await fsp.writeFile('o', String(revenue));
`},
		{"n05_cjs_require_node_crypto", "scripts/sum.js", nil, map[string]string{"": `{
  "private": true
}`}, nil, `const { createHash } = require('node:crypto');
const lots = [];
const fee = 0.05;
const revenue = lots.reduce((s, lot) => s + lot.price * lot.count * (1 - fee), 0);
module.exports = { revenue };
`},
		{"n06_dynamic_import_node_path", "scripts/sum.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module"
}`}, []int{5}, `const { join } = await import('node:path');
type Lot = { price: number; count: number };
const lots: Lot[] = [];
const fee = 0.05;
const revenue = lots.reduce((s, lot) => s + lot.price * lot.count * (1 - fee), 0);
`},
		{"n07_side_effect_node_import", "scripts/sum.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module"
}`}, nil, `import 'node:process';
type Lot = { price: number; count: number };
const lots: Lot[] = [];
const fee = 0.05;
const revenue = lots.reduce((s, lot) => s + lot.price * lot.count * (1 - fee), 0);
`},
		{"n08_multiline_import_node", "scripts/sum.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module"
}`}, nil, `import {
  readFileSync,
  writeFileSync,
} from 'node:fs';
type Lot = { price: number; count: number };
const lots: Lot[] = [];
const fee = 0.05;
const revenue = lots.reduce((s, lot) => s + lot.price * lot.count * (1 - fee), 0);
`},
		{"n09_default_plus_type_node", "scripts/sum.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module"
}`}, nil, `import fs, { type Stats } from 'node:fs';
type Lot = { price: number; count: number };
const lots: Lot[] = [];
const fee = 0.05;
const revenue = lots.reduce((s, lot) => s + lot.price * lot.count * (1 - fee), 0);
`},
		{"n10_type_then_value_node", "scripts/sum.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module"
}`}, nil, `import type { Stats } from 'node:fs';
import { statSync } from 'node:fs';
type Lot = { price: number; count: number };
const lots: Lot[] = [];
const fee = 0.05;
const revenue = lots.reduce((s, lot) => s + lot.price * lot.count * (1 - fee), 0);
`},
		{"n11_express_server", "server/app.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module"
}`}, nil, `import express from 'express';
const app = express();
const fee = 0.05;
app.post('/total', (req, res) => {
  const items = req.body.items as { amount: string }[];
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  res.json({ total });
});
`},
		{"n12_fastify_subpath", "server/app.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module"
}`}, nil, `import cors from 'fastify/cors';
const items: { amount: string }[] = [];
export function t() {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"n13_pg_pool", "db/report.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module"
}`}, nil, `import { Pool } from 'pg';
const pool = new Pool();
type Lot = { price: number; count: number };
const lots: Lot[] = [];
const fee = 0.05;
const revenue = lots.reduce((s, lot) => s + lot.price * lot.count * (1 - fee), 0);
`},
		{"n14_server_only_side_effect", "lib/totals.ts", []string{""}, nil, nil, `import 'server-only';
export function cartTotal(items: { amount: string }[]) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"n15_next_route_handler", "app/api/total/route.ts", []string{""}, nil, nil, `import { NextResponse } from 'next/server';
export async function POST(req: Request) {
  const items = (await req.json()) as { amount: string }[];
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return NextResponse.json({ total });
}
`},
		{"n16_use_server_after_license", "app/actions.ts", []string{""}, nil, nil, `/**
 * Copyright 2026 Example.
 */
'use server';
export async function checkout(items: { amount: string }[]) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"n17_use_strict_then_use_server", "app/actions.js", []string{""}, nil, nil, `"use strict";
"use server";
export async function checkout(items) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"n18_process_argv", "scripts/sum.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module"
}`}, []int{5}, `const [, , file] = process.argv;
type Lot = { price: number; count: number };
const lots: Lot[] = [];
const fee = 0.05;
const revenue = lots.reduce((s, lot) => s + lot.price * lot.count * (1 - fee), 0);
`},
		{"n19_require_main", "scripts/sum.js", nil, map[string]string{"": `{
  "private": true
}`}, []int{3}, `const lots = [];
const fee = 0.05;
const revenue = lots.reduce((s, lot) => s + lot.price * lot.count * (1 - fee), 0);
if (require.main === module) console.log(revenue);
`},
		{"n20_dirname_value", "scripts/sum.js", nil, map[string]string{"": `{
  "private": true
}`}, []int{5}, `const path = require('path');
const file = path.join(__dirname, 'lots.json');
const lots = require(file);
const fee = 0.05;
const revenue = lots.reduce((s, lot) => s + lot.price * lot.count * (1 - fee), 0);
`},
		{"n21_process_exit", "scripts/sum.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module"
}`}, []int{4}, `type Lot = { price: number; count: number };
const lots: Lot[] = [];
const fee = 0.05;
const revenue = lots.reduce((s, lot) => s + lot.price * lot.count * (1 - fee), 0);
if (revenue < 0) process.exit(1);
`},
		{"n22_process_stdout_spaced", "scripts/sum.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module"
}`}, []int{4}, `type Lot = { price: number; count: number };
const lots: Lot[] = [];
const fee = 0.05;
const revenue = lots.reduce((s, lot) => s + lot.price * lot.count * (1 - fee), 0);
process . stdout . write(String(revenue));
`},
		{"n23_process_stdin_on", "scripts/sum.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module"
}`}, []int{5}, `process.stdin.on('data', () => {});
type Lot = { price: number; count: number };
const lots: Lot[] = [];
const fee = 0.05;
const revenue = lots.reduce((s, lot) => s + lot.price * lot.count * (1 - fee), 0);
`},
		{"n24_global_in_template_expr", "scripts/sum.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module"
}`}, []int{4}, "type Lot = { price: number; count: number };\nconst lots: Lot[] = [];\nconst fee = 0.05;\nconst revenue = lots.reduce((s, lot) => s + lot.price * lot.count * (1 - fee), 0);\nconsole.log(`args: ${process.argv.join(' ')} -> ${revenue}`);\n"},
		{"n25_mjs_node_import", "scripts/sum.mjs", nil, map[string]string{"": `{
  "private": true,
  "type": "module"
}`}, nil, `import { readFileSync } from 'node:fs';
const lots = [];
const fee = 0.05;
const revenue = lots.reduce((s, lot) => s + lot.price * lot.count * (1 - fee), 0);
`},
		{"n26_cjs_ext_node_require", "scripts/sum.cjs", nil, map[string]string{"": `{
  "private": true
}`}, nil, `const fs = require('node:fs');
const lots = [];
const fee = 0.05;
const revenue = lots.reduce((s, lot) => s + lot.price * lot.count * (1 - fee), 0);
`},
		{"n27_ink_cli_tsx_no_shebang", "src/cli.tsx", nil, map[string]string{"": `{
  "private": true,
  "type": "module"
}`}, []int{7}, `import React from 'react';
import { render, Text } from 'ink';
import { readFileSync } from 'node:fs';
type Lot = { price: number; count: number };
const lots: Lot[] = JSON.parse(readFileSync('lots.json', 'utf8'));
const fee = 0.05;
const revenue = lots.reduce((s, lot) => s + lot.price * lot.count * (1 - fee), 0);
render(<Text>{revenue}</Text>);
`},
		{"n28_vite_config_style_script", "scripts/prices.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "dependencies": {
    "react": "^18.3.1",
    "react-dom": "^18.3.1"
  },
  "devDependencies": {
    "vite": "^5.4.0",
    "@vitejs/plugin-react": "^4.3.0",
    "typescript": "^5.5.0"
  }
}`}, nil, `import { fileURLToPath } from 'node:url';
const here = fileURLToPath(import.meta.url);
type Lot = { price: number; count: number };
const lots: Lot[] = [];
const fee = 0.05;
const revenue = lots.reduce((s, lot) => s + lot.price * lot.count * (1 - fee), 0);
`},
		{"n29_koa_require", "server/index.js", nil, map[string]string{"": `{
  "private": true
}`}, nil, `const Koa = require('koa');
const items = [];
function t() {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"n30_next_headers_no_jsx", "app/lib/cart.ts", []string{""}, nil, nil, `import { cookies } from 'next/headers';
export function cartTotal(items: { amount: string }[]) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"r01_loader_function", "app/routes/orders.tsx", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "dependencies": {
    "@remix-run/node": "^2.11.0",
    "@remix-run/react": "^2.11.0",
    "react": "^18.3.1"
  }
}`}, []int{6, 11}, `import { json } from '@remix-run/node';
import { useLoaderData } from '@remix-run/react';
declare const db: { items(): Promise<unknown> };
export async function loader() {
  const items = (await db.items()) as { amount: string }[];
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return json({ items, total });
}
export default function Orders() {
  const { items } = useLoaderData<typeof loader>();
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return <div>{total}</div>;
}
`},
		{"r02_loader_const_arrow", "app/routes/orders.tsx", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "dependencies": {
    "@remix-run/node": "^2.11.0",
    "@remix-run/react": "^2.11.0",
    "react": "^18.3.1"
  }
}`}, []int{6, 11}, `import { json } from '@remix-run/node';
import { useLoaderData } from '@remix-run/react';
declare const db: { items(): Promise<unknown> };
export const loader = async () => {
  const items = (await db.items()) as { amount: string }[];
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return json({ items, total });
};
export default function Orders() {
  const { items } = useLoaderData<typeof loader>();
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return <div>{total}</div>;
}
`},
		{"r03_loader_export_list", "app/routes/orders.tsx", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "dependencies": {
    "@remix-run/node": "^2.11.0",
    "@remix-run/react": "^2.11.0",
    "react": "^18.3.1"
  }
}`}, []int{6, 11}, `import { json } from '@remix-run/node';
import { useLoaderData } from '@remix-run/react';
declare const db: { items(): Promise<unknown> };
async function loader() {
  const items = (await db.items()) as { amount: string }[];
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return json({ items, total });
}
export default function Orders() {
  const { items } = useLoaderData<typeof loader>();
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return <div>{total}</div>;
}
export { loader };
`},
		{"r04_action_export_as", "app/routes/orders.tsx", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "dependencies": {
    "@remix-run/node": "^2.11.0",
    "@remix-run/react": "^2.11.0",
    "react": "^18.3.1"
  }
}`}, []int{6, 12}, `import { json } from '@remix-run/node';
import { useLoaderData } from '@remix-run/react';
declare const db: { items(): Promise<unknown> };
async function save() {
  const items = (await db.items()) as { amount: string }[];
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return json({ items, total });
}
export { save as action };
export default function Orders() {
  const { items } = useLoaderData<any>();
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return <div>{total}</div>;
}
`},
		{"r05_action_wrapped", "app/routes/orders.tsx", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "dependencies": {
    "@remix-run/node": "^2.11.0",
    "@remix-run/react": "^2.11.0",
    "react": "^18.3.1"
  }
}`}, []int{7, 12}, `import { json } from '@remix-run/node';
import { useLoaderData } from '@remix-run/react';
declare const db: { items(): Promise<unknown> };
declare function withAuth<T>(f: T): T;
export const action = withAuth(async ({ request }: { request: Request }) => {
  const items = (await db.items()) as { amount: string }[];
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return json({ items, total });
});
export default function Orders() {
  const { items } = useLoaderData<any>();
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return <div>{total}</div>;
}
`},
		{"r06_loader_return_type", "app/routes/orders.tsx", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "dependencies": {
    "@remix-run/node": "^2.11.0",
    "@remix-run/react": "^2.11.0",
    "react": "^18.3.1"
  }
}`}, []int{6, 11}, `import { json, type LoaderFunctionArgs, type TypedResponse } from '@remix-run/node';
import { useLoaderData } from '@remix-run/react';
declare const db: { items(): Promise<unknown> };
export async function loader({ request }: LoaderFunctionArgs): Promise<TypedResponse<{ total: number }>> {
  const items = (await db.items()) as { amount: string }[];
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return json({ items, total });
}
export default function Orders() {
  const { items } = useLoaderData<typeof loader>();
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return <div>{total}</div>;
}
`},
		{"r07_loader_node_sign_no_remix_import", "app/routes/orders.tsx", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "dependencies": {
    "@remix-run/node": "^2.11.0",
    "@remix-run/react": "^2.11.0",
    "react": "^18.3.1"
  }
}`}, []int{4, 8}, `import { readFile } from 'node:fs/promises';
export async function loader() {
  const items = JSON.parse(await readFile('i.json', 'utf8')) as { amount: string }[];
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return { items };
}
export default function Orders({ items }: { items: { amount: string }[] }) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return <div>{total}</div>;
}
`},
		{"r08_loader_type_only_remix", "app/routes/orders.tsx", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "dependencies": {
    "@remix-run/node": "^2.11.0",
    "@remix-run/react": "^2.11.0",
    "react": "^18.3.1"
  }
}`}, []int{5}, `import type { LoaderFunctionArgs } from '@remix-run/node';
declare const db: { items(): Promise<unknown> };
export async function loader({ request }: LoaderFunctionArgs) {
  const items = (await db.items()) as { amount: string }[];
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return { items };
}
`},
		{"r09_loader_no_sign_no_remix", "app/routes/orders.tsx", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "dependencies": {
    "react": "^18.3.1",
    "react-dom": "^18.3.1"
  },
  "devDependencies": {
    "vite": "^5.4.0",
    "@vitejs/plugin-react": "^4.3.0",
    "typescript": "^5.5.0"
  }
}`}, []int{4}, `declare const db: { items(): Promise<unknown> };
export async function loader() {
  const items = (await db.items()) as { amount: string }[];
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return { items };
}
`},
		{"r10_resource_route_no_jsx", "app/routes/api.total.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "dependencies": {
    "@remix-run/node": "^2.11.0",
    "@remix-run/react": "^2.11.0",
    "react": "^18.3.1"
  }
}`}, []int{5}, `import { json } from '@remix-run/node';
declare const db: { items(): Promise<unknown> };
export async function loader() {
  const items = (await db.items()) as { amount: string }[];
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return json({ items, total });
}
`},
		{"r11_nested_loader_not_export", "app/routes/orders.tsx", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "dependencies": {
    "@remix-run/node": "^2.11.0",
    "@remix-run/react": "^2.11.0",
    "react": "^18.3.1"
  }
}`}, []int{7}, `import { json } from '@remix-run/node';
import { useLoaderData } from '@remix-run/react';
declare const db: { items(): Promise<unknown> };
export default function Orders() {
  const { items } = useLoaderData<any>();
  function loader() {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
    return total;
  }
  return <div>{loader()}</div>;
}
`},
		{"t00_ticket_example", "tools/report.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module"
}`}, nil, `#!/usr/bin/env node
// CLI reads prices from JSON, sums the revenue and writes a file; no browser.
import { readFileSync, writeFileSync } from "node:fs";

type Lot = { price: number; count: number };
const lots = JSON.parse(readFileSync(process.argv[2] ?? "lots.json", "utf8")) as Lot[];
const fee = 0.05;
const revenue = lots.reduce((sum, lot) => sum + lot.price * lot.count * (1 - fee), 0);
writeFileSync(process.argv[3] ?? "out.json", JSON.stringify({ revenue: Math.round(revenue) }));
`},
		{"t01_ticket_example_crlf", "tools/report.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module"
}`}, nil, "#!/usr/bin/env node\r\n// CLI reads prices from JSON, sums the revenue and writes a file; no browser.\r\nimport { readFileSync, writeFileSync } from \"node:fs\";\r\n\r\ntype Lot = { price: number; count: number };\r\nconst lots = JSON.parse(readFileSync(process.argv[2] ?? \"lots.json\", \"utf8\")) as Lot[];\r\nconst fee = 0.05;\r\nconst revenue = lots.reduce((sum, lot) => sum + lot.price * lot.count * (1 - fee), 0);\r\nwriteFileSync(process.argv[3] ?? \"out.json\", JSON.stringify({ revenue: Math.round(revenue) }));\r\n"},
		{"x01_gssp_const_typed", "pages/orders.tsx", []string{""}, nil, []int{4, 8}, `import type { GetServerSideProps } from 'next';
export const getServerSideProps: GetServerSideProps = async (ctx) => {
  const items = (await (await fetch('https://api/items')).json()) as { amount: string }[];
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return { props: { items, total } };
};
export default function Page({ items }: { items: { amount: string }[] }) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return <div>{total}</div>;
}
`},
		{"x02_gsp_function_after_page", "pages/orders.tsx", []string{""}, nil, []int{2, 7}, `export default function Page({ items }: { items: { amount: string }[] }) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return <div>{total}</div>;
}
export async function getStaticProps() {
  const items = (await (await fetch('https://api/items')).json()) as { amount: string }[];
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return { props: { items, total } };
}
`},
		{"x03_gssp_export_as", "pages/orders.tsx", []string{""}, nil, []int{3, 8}, `async function load() {
  const items = (await (await fetch('https://api/items')).json()) as { amount: string }[];
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return { props: { items, total } };
}
export { load as getServerSideProps };
export default function Page({ items }: { items: { amount: string }[] }) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return <div>{total}</div>;
}
`},
		{"x04_gsp_export_list", "pages/orders.tsx", []string{""}, nil, []int{4, 9}, `const getStaticPaths = async () => ({ paths: [], fallback: false });
async function getStaticProps() {
  const items = (await (await fetch('https://api/items')).json()) as { amount: string }[];
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return { props: { items, total } };
}
export { getStaticPaths, getStaticProps };
export default function Page({ items }: { items: { amount: string }[] }) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return <div>{total}</div>;
}
`},
		{"x05_gssp_wrapped_call", "pages/orders.tsx", []string{""}, nil, []int{4, 8}, `import { wrapper } from '../store';
export const getServerSideProps = wrapper.getServerSideProps((store) => async (ctx) => {
  const items = (await (await fetch('https://api/items')).json()) as { amount: string }[];
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return { props: { items, total } };
});
export default function Page({ items }: { items: { amount: string }[] }) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return <div>{total}</div>;
}
`},
		{"x06_gsp_return_type_multiline", "pages/orders.tsx", []string{""}, nil, []int{5, 9}, `export async function getStaticProps(): Promise<{
  props: { total: number };
}> {
  const items = (await (await fetch('https://api/items')).json()) as { amount: string }[];
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return { props: { items, total } };
}
export default function Page({ items }: { items: { amount: string }[] }) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return <div>{total}</div>;
}
`},
		{"x07_gsp_allman_brace", "pages/orders.tsx", []string{""}, nil, []int{4, 8}, `export async function getStaticProps()
{
  const items = (await (await fetch('https://api/items')).json()) as { amount: string }[];
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return { props: { items, total } };
}
export default function Page({ items }: { items: { amount: string }[] }) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return <div>{total}</div>;
}
`},
		{"x08_gsp_satisfies_then_page", "pages/orders.tsx", []string{""}, nil, []int{4, 8}, `import type { GetStaticProps } from 'next';
export const getStaticProps = (async () => {
  const items = (await (await fetch('https://api/items')).json()) as { amount: string }[]
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return { props: { items, total } }
}) satisfies GetStaticProps
export default function Page({ items }: { items: { amount: string }[] }) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0)
  return <div>{total}</div>
}
`},
		{"x09_gsp_alias_no_semicolons lib/static.ts", "lib/static.ts", []string{""}, nil, nil, `export async function defaultStaticProps() {
  return { props: {} }
}
`},
		{"x09_gsp_alias_no_semicolons pages/orders.tsx", "pages/orders.tsx", []string{""}, nil, []int{4}, `import { defaultStaticProps } from '../lib/static'
export const getStaticProps = defaultStaticProps
export default function Page({ items }: { items: { amount: string }[] }) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0)
  return <div>{total}</div>
}
`},
		{"x10_gsp_regex_paren_then_page", "pages/orders.tsx", []string{""}, nil, []int{4, 8}, `export async function getStaticProps() {
  const slug = 'a(b'.replace(/\(/g, '');
  const items = (await (await fetch('https://api/items')).json()) as { amount: string }[];
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return { props: { items, total } };
}
export default function Page({ items }: { items: { amount: string }[] }) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return <div>{total}</div>;
}
`},
		{"x11_page_regex_brace_before_gsp", "pages/orders.tsx", []string{""}, nil, []int{3, 8}, `const re = /\{/;
export default function Page({ items }: { items: { amount: string }[] }) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return <div>{total}</div>;
}
export async function getStaticProps() {
  const items = (await (await fetch('https://api/items')).json()) as { amount: string }[];
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return { props: { items, total } };
}
`},
		{"x12_node_import_plus_page", "pages/blog.tsx", []string{""}, nil, []int{5, 9}, `import { readFile } from 'node:fs/promises';
export async function getStaticProps() {
  const raw = await readFile('items.json', 'utf8');
  const items = JSON.parse(raw) as { amount: string }[];
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return { props: { items } };
}
export default function Page({ items }: { items: { amount: string }[] }) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return <div>{total}</div>;
}
`},
		{"x13_use_server_in_fn_body", "app/cart/page.tsx", []string{""}, nil, []int{3, 7}, `async function checkout(items: { amount: string }[]) {
  'use server';
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
export default function Page({ items }: { items: { amount: string }[] }) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return <div>{total}</div>;
}
`},
		{"x14_use_server_arrow_body", "app/cart/page.tsx", []string{""}, nil, []int{2, 7}, `export default function Page({ items }: { items: { amount: string }[] }) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return <div>{total}</div>;
}
const checkout = async (items: { amount: string }[]) => {
  "use server"
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0)
  return total
}
`},
		{"x15_rsc_next_headers_jsx", "app/orders/page.tsx", []string{""}, nil, []int{4}, `import { cookies } from 'next/headers';
export default async function Page() {
  const items = JSON.parse(cookies().get('i')?.value ?? '[]') as { amount: string }[];
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return <div>{total}</div>;
}
`},
		{"x16_pages_api_type_next", "pages/api/total.ts", []string{""}, nil, nil, `import type { NextApiRequest, NextApiResponse } from 'next';
export default function handler(req: NextApiRequest, res: NextApiResponse) {
  const items = req.body as { amount: string }[];
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  res.json({ total });
}
`},
		{"x17_middleware", "middleware.ts", []string{""}, nil, nil, `import { NextResponse, type NextRequest } from 'next/server';
export function middleware(req: NextRequest) {
  const items = JSON.parse(req.cookies.get('i')?.value ?? '[]') as { amount: string }[];
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return NextResponse.next();
}
`},
		{"x18_gsp_i18n_factory_nosemi", "pages/orders.tsx", []string{""}, nil, []int{4}, `import { makeStaticProps } from '../lib/getStatic'
export const getStaticProps = makeStaticProps(['common'])
export default function Page({ items }: { items: { amount: string }[] }) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0)
  return <div>{total}</div>
}
`},
		{"x19_gsp_then_helper_component", "pages/orders.tsx", []string{""}, nil, []int{3}, `export const getStaticProps = async () => ({ props: {} })
function Row({ items }: { items: { amount: string }[] }) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0)
  return <span>{total}</span>
}
export default Row
`},
		{"x20_next_docs_satisfies_gssp", "pages/index.tsx", []string{""}, nil, []int{14}, `import type { InferGetServerSidePropsType, GetServerSideProps } from 'next'

type Repo = { name: string; stargazers_count: number; lines: { amount: string }[] }

export const getServerSideProps = (async () => {
  const res = await fetch('https://api.github.com/repos/vercel/next.js')
  const repo: Repo = await res.json()
  return { props: { repo } }
}) satisfies GetServerSideProps<{ repo: Repo }>

export default function Page({
  repo,
}: InferGetServerSidePropsType<typeof getServerSideProps>) {
  const total = repo.lines.reduce((acc, it) => acc + parseFloat(it.amount), 0)
  return (
    <main>
      <p>{total}</p>
    </main>
  )
}
`},
		{"m35_selfclosing_jsx_node_sign", "pages/p.tsx", []string{""}, nil, []int{7}, `import { readFile } from 'node:fs/promises';
import { Price } from '../components/Price';
export async function getStaticProps() {
  return { props: { items: JSON.parse(await readFile('i.json', 'utf8')) } };
}
export default function Page({ items }: { items: { amount: string }[] }) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return <Price value={total} />;
}
`},
		{"x21_gsp_last_no_final_newline", "pages/p.tsx", []string{""}, nil, []int{6}, `export default function Page() {
  return <div />;
}
export async function getStaticProps() {
  const items = (await (await fetch("https://api/items")).json()) as { amount: string }[];
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return { props: { total } };
}`},
		{"a00_ticket", "tools/report.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module"
}`}, nil, `#!/usr/bin/env node
// CLI reads prices from JSON, sums the revenue and writes a file; no browser.
import { readFileSync, writeFileSync } from "node:fs";

type Lot = { price: number; count: number };
const lots = JSON.parse(readFileSync(process.argv[2] ?? "lots.json", "utf8")) as Lot[];
const fee = 0.05;
const revenue = lots.reduce((sum, lot) => sum + lot.price * lot.count * (1 - fee), 0);
writeFileSync(process.argv[3] ?? "out.json", JSON.stringify({ revenue: Math.round(revenue) }));
`},
		{"a01_ticket_under_vite_src_no_sign", "src/report.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "dependencies": {
    "react": "^18.3.1",
    "react-dom": "^18.3.1"
  },
  "devDependencies": {
    "vite": "^5.4.0",
    "typescript": "^5.5.0"
  }
}`}, []int{6}, `// CLI reads prices from JSON, sums the revenue and writes a file; no browser.

type Lot = { price: number; count: number };
const lots = JSON.parse(readFileSync(process.argv[2] ?? "lots.json", "utf8")) as Lot[];
const fee = 0.05;
const revenue = lots.reduce((sum, lot) => sum + lot.price * lot.count * (1 - fee), 0);
writeFileSync(process.argv[3] ?? "out.json", JSON.stringify({ revenue: Math.round(revenue) }));
`},
		{"f01_typeof_import_node", "src/lib/cart.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "dependencies": {
    "react": "^18.3.1",
    "react-dom": "^18.3.1"
  },
  "devDependencies": {
    "vite": "^5.4.0",
    "typescript": "^5.5.0"
  }
}`}, []int{5}, `type Fs = typeof import('node:fs');
export let fsRef: Fs | undefined;
type Item = { amount: string };
export function cartTotal(items: Item[]) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"f02_import_type_position_express", "src/api/types.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "dependencies": {
    "react": "^18.3.1",
    "react-dom": "^18.3.1"
  },
  "devDependencies": {
    "vite": "^5.4.0",
    "typescript": "^5.5.0"
  }
}`}, []int{4}, `export type Handler = (req: import('express').Request) => void;
type Item = { amount: string };
export function cartTotal(items: Item[]) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"f03_import_type_star_pg", "src/lib/cart.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "dependencies": {
    "react": "^18.3.1",
    "react-dom": "^18.3.1"
  },
  "devDependencies": {
    "vite": "^5.4.0",
    "typescript": "^5.5.0"
  }
}`}, []int{5}, `import type * as pg from 'pg';
export type Row = pg.QueryResultRow;
type Item = { amount: string };
export function cartTotal(items: Item[]) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"f04_named_types_multiline", "src/lib/cart.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "dependencies": {
    "react": "^18.3.1",
    "react-dom": "^18.3.1"
  },
  "devDependencies": {
    "vite": "^5.4.0",
    "typescript": "^5.5.0"
  }
}`}, []int{8}, `import {
  type Request,
  type Response,
} from 'express';
export type H = (a: Request, b: Response) => void;
type Item = { amount: string };
export function cartTotal(items: Item[]) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"f05_use_server_template_head", "src/lib/cart.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "dependencies": {
    "react": "^18.3.1",
    "react-dom": "^18.3.1"
  },
  "devDependencies": {
    "vite": "^5.4.0",
    "typescript": "^5.5.0"
  }
}`}, []int{4}, "`use server`;\ntype Item = { amount: string };\nexport function cartTotal(items: Item[]) {\n  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);\n  return total;\n}\n"},
		{"f06_use_server_after_import", "src/lib/cart.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "dependencies": {
    "react": "^18.3.1",
    "react-dom": "^18.3.1"
  },
  "devDependencies": {
    "vite": "^5.4.0",
    "typescript": "^5.5.0"
  }
}`}, []int{6}, `import { z } from 'zod';
'use server';
export const S = z.string();
type Item = { amount: string };
export function cartTotal(items: Item[]) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"f07_use_server_in_comment", "src/lib/cart.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "dependencies": {
    "react": "^18.3.1",
    "react-dom": "^18.3.1"
  },
  "devDependencies": {
    "vite": "^5.4.0",
    "typescript": "^5.5.0"
  }
}`}, []int{5}, `// 'use server'
/* "use server" */
type Item = { amount: string };
export function cartTotal(items: Item[]) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"f08_snippet_string", "src/lib/snippet.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "dependencies": {
    "react": "^18.3.1",
    "react-dom": "^18.3.1"
  },
  "devDependencies": {
    "vite": "^5.4.0",
    "typescript": "^5.5.0"
  }
}`}, []int{5}, `export const SNIPPET = "import { readFileSync } from 'node:fs'";
export const REQ = 'const pg = require("pg")';
type Item = { amount: string };
export function cartTotal(items: Item[]) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"f09_snippet_template", "src/lib/snippet.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "dependencies": {
    "react": "^18.3.1",
    "react-dom": "^18.3.1"
  },
  "devDependencies": {
    "vite": "^5.4.0",
    "typescript": "^5.5.0"
  }
}`}, []int{7}, "export const code = (n: string) => `#!/usr/bin/env node\nimport express from 'express';\nconst x = require('node:fs');\n${n}`;\ntype Item = { amount: string };\nexport function cartTotal(items: Item[]) {\n  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);\n  return total;\n}\n"},
		{"f10_comment_imports", "src/lib/cart.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "dependencies": {
    "react": "^18.3.1",
    "react-dom": "^18.3.1"
  },
  "devDependencies": {
    "vite": "^5.4.0",
    "typescript": "^5.5.0"
  }
}`}, []int{8}, `// import fs from 'node:fs'
/* const pg = require('pg') */
/**
 * @example import { NextResponse } from 'next/server'
 */
type Item = { amount: string };
export function cartTotal(items: Item[]) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"f11_method_require_import", "src/lib/cart.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "dependencies": {
    "react": "^18.3.1",
    "react-dom": "^18.3.1"
  },
  "devDependencies": {
    "vite": "^5.4.0",
    "typescript": "^5.5.0"
  }
}`}, []int{7}, `declare const loader: any;
const a = loader.require('pg');
const b = loader?.import('node:fs');
const c = window.require?.('express');
type Item = { amount: string };
export function cartTotal(items: Item[]) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"f12_dollar_require", "src/lib/cart.js", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "dependencies": {
    "react": "^18.3.1",
    "react-dom": "^18.3.1"
  },
  "devDependencies": {
    "vite": "^5.4.0",
    "typescript": "^5.5.0"
  }
}`}, []int{4}, `const $require = (n) => window.modules[n];
const db = $require('pg');
export function cartTotal(items) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"f13_shebang_in_string", "src/lib/cart.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "dependencies": {
    "react": "^18.3.1",
    "react-dom": "^18.3.1"
  },
  "devDependencies": {
    "vite": "^5.4.0",
    "typescript": "^5.5.0"
  }
}`}, []int{4}, `const head = '#!/usr/bin/env node';
type Item = { amount: string };
export function cartTotal(items: Item[]) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"f14_jsdoc_type_import", "src/lib/cart.js", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "dependencies": {
    "react": "^18.3.1",
    "react-dom": "^18.3.1"
  },
  "devDependencies": {
    "vite": "^5.4.0",
    "typescript": "^5.5.0"
  }
}`}, []int{4}, `/** @type {import('express').Request | undefined} */
let req;
export function cartTotal(items) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"f15_import_type_equals", "src/lib/cart.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "dependencies": {
    "react": "^18.3.1",
    "react-dom": "^18.3.1"
  },
  "devDependencies": {
    "vite": "^5.4.0",
    "typescript": "^5.5.0"
  }
}`}, []int{5}, `import type pg = require('pg');
export type P = pg.Pool;
type Item = { amount: string };
export function cartTotal(items: Item[]) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"f16_lookalike_packages", "src/lib/cart.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "dependencies": {
    "react": "^18.3.1",
    "react-dom": "^18.3.1"
  },
  "devDependencies": {
    "vite": "^5.4.0",
    "typescript": "^5.5.0"
  }
}`}, []int{9}, `import pgp from 'pg-promise-browser';
import koaLike from 'koa-compose';
import { ex } from 'express-validator-lite';
import { srv } from 'next/server-actions-shim';
import n from 'nodemailer-preview';
import { node } from '@/node:helpers';
type Item = { amount: string };
export function cartTotal(items: Item[]) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"f17_next_client_navigation", "src/lib/cart.ts", []string{""}, nil, []int{6}, `'use client';
import { useRouter } from 'next/navigation';
import Link from 'next/link';
type Item = { amount: string };
export function cartTotal(items: Item[]) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"f18_vite_env_import_meta", "src/lib/cart.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "dependencies": {
    "react": "^18.3.1",
    "react-dom": "^18.3.1"
  },
  "devDependencies": {
    "vite": "^5.4.0",
    "typescript": "^5.5.0"
  }
}`}, []int{5}, `const base = import.meta.env.VITE_API;
const mod = import.meta.glob('./*.ts');
type Item = { amount: string };
export function cartTotal(items: Item[]) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"f19_require_actual_like", "src/lib/cart.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "dependencies": {
    "react": "^18.3.1",
    "react-dom": "^18.3.1"
  },
  "devDependencies": {
    "vite": "^5.4.0",
    "typescript": "^5.5.0"
  }
}`}, []int{6}, `declare const vi: any;
const real = vi.importActual('node:fs');
const rr = requireActual('pg');
type Item = { amount: string };
export function cartTotal(items: Item[]) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"f20_import_in_regex", "src/lib/cart.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "dependencies": {
    "react": "^18.3.1",
    "react-dom": "^18.3.1"
  },
  "devDependencies": {
    "vite": "^5.4.0",
    "typescript": "^5.5.0"
  }
}`}, []int{5}, `const IMPORT_RE = /import x from 'node:fs'/;
const REQ_RE = /require\('pg'\)/;
type Item = { amount: string };
export function cartTotal(items: Item[]) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"f21_object_key_import", "src/lib/cart.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "dependencies": {
    "react": "^18.3.1",
    "react-dom": "^18.3.1"
  },
  "devDependencies": {
    "vite": "^5.4.0",
    "typescript": "^5.5.0"
  }
}`}, []int{4}, `const map = { import: 'node:fs', require: "pg" };
type Item = { amount: string };
export function cartTotal(items: Item[]) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"f22_typeof_import_next_server", "src/lib/cart.ts", []string{""}, nil, []int{5}, `'use client';
export type Res = InstanceType<typeof import('next/server').NextResponse>;
type Item = { amount: string };
export function cartTotal(items: Item[]) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"j01_shebang_ink_tsx", "tools/cli.tsx", nil, map[string]string{"": `{
  "private": true,
  "type": "module"
}`}, []int{6}, `#!/usr/bin/env node
import { render, Text } from 'ink';
type Lot = { price: number; count: number };
const lots: Lot[] = [];
const fee = 0.05;
const revenue = lots.reduce((s, lot) => s + lot.price * lot.count * (1 - fee), 0);
render(<Text>{revenue}</Text>);
`},
		{"j02_next_page_node_fragment_only", "pages/total.tsx", []string{""}, nil, []int{7}, `import { readFile } from 'node:fs/promises';
type Item = { amount: string };
export async function getStaticProps() {
  return { props: { items: JSON.parse(await readFile('items.json', 'utf8')) } };
}
export default function Total({ items }: { items: Item[] }) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return <>{total.toFixed(2)}</>;
}
`},
		{"j03_next_page_node_apostrophe_jsx", "pages/total.tsx", []string{""}, nil, []int{7}, `import { readFile } from 'node:fs/promises';
type Item = { amount: string };
export async function getStaticProps() {
  return { props: { items: JSON.parse(await readFile('items.json', 'utf8')) } };
}
export default function Total({ items }: { items: Item[] }) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return <p>You'll pay {total.toFixed(2)}</p>;
}
`},
		{"j04_rsc_next_headers_fragment", "app/cart/page.tsx", []string{""}, nil, []int{5}, `import { cookies } from 'next/headers';
type Item = { amount: string };
export default async function Page() {
  const items: Item[] = JSON.parse((await cookies()).get('cart')?.value ?? '[]');
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return <>{total}</>;
}
`},
		{"j05_pages_api_og_tsx", "pages/api/og.tsx", []string{""}, nil, []int{4}, `type Item = { amount: string };
export default function handler(req: any) {
  const items: Item[] = req.body;
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return <div style={{ display: 'flex' }}>{total}</div>;
}
`},
		{"j06_use_server_with_jsx", "app/actions.tsx", []string{""}, nil, []int{4}, `'use server';
type Item = { amount: string };
export async function receipt(items: Item[]) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return <b>{total}</b>;
}
`},
		{"j07_express_with_jsx_ssr", "server/ssr.tsx", nil, map[string]string{"": `{
  "private": true,
  "type": "module"
}`}, []int{4}, `import express from 'express';
type Item = { amount: string };
export function page(items: Item[]) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return <html><body>{total}</body></html>;
}
`},
		{"j08_apostrophe_multiline_jsx", "pages/total.tsx", []string{""}, nil, []int{7}, `import { readFile } from 'node:fs/promises';
type Item = { amount: string };
export async function getStaticProps() {
  return { props: { items: JSON.parse(await readFile('items.json', 'utf8')) } };
}
export default function Total({ items }: { items: Item[] }) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return (
    <p>
      You'll pay {total.toFixed(2)}
    </p>
  );
}
`},
		{"j09_remix_node_crypto_apostrophe", "app/routes/cart.tsx", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "dependencies": {
    "@remix-run/node": "^2.11.0",
    "@remix-run/react": "^2.11.0",
    "react": "^18.3.1"
  }
}`}, []int{9}, `import { randomUUID } from 'node:crypto';
import { useLoaderData } from '@remix-run/react';
type Item = { amount: string };
export async function loader() {
  return { id: randomUUID(), items: [] as Item[] };
}
export default function Cart() {
  const { items } = useLoaderData<typeof loader>();
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return <span>Today's total: {total}</span>;
}
`},
		{"j10_url_text_jsx", "pages/total.tsx", []string{""}, nil, []int{7}, `import { readFile } from 'node:fs/promises';
type Item = { amount: string };
export async function getStaticProps() {
  return { props: { items: JSON.parse(await readFile('items.json', 'utf8')) } };
}
export default function Total({ items }: { items: Item[] }) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return <p>{total} - see https://shop.example/terms</p>;
}
`},
		{"j11_two_tags_one_apostrophe_line", "pages/total.tsx", []string{""}, nil, []int{7}, `import { readFile } from 'node:fs/promises';
type Item = { amount: string };
export async function getStaticProps() {
  return { props: { items: JSON.parse(await readFile('items.json', 'utf8')) } };
}
export default function Total({ items }: { items: Item[] }) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return <div><h1>Cart</h1><p>You'll pay {total}</p></div>;
}
`},
		{"p01_pages_api_vite", "src/pages/api/cart.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "dependencies": {
    "react": "^18.3.1",
    "react-dom": "^18.3.1"
  },
  "devDependencies": {
    "vite": "^5.4.0",
    "typescript": "^5.5.0"
  }
}`}, []int{3}, `type Item = { amount: string };
export function cartTotal(items: Item[]) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"p02_app_route_vite", "src/app/cart/route.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "dependencies": {
    "react": "^18.3.1",
    "react-dom": "^18.3.1"
  },
  "devDependencies": {
    "vite": "^5.4.0",
    "typescript": "^5.5.0"
  }
}`}, []int{3}, `type Item = { amount: string };
export function cartTotal(items: Item[]) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"p03_route_remix", "app/routes/cart/route.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "dependencies": {
    "@remix-run/node": "^2.11.0",
    "@remix-run/react": "^2.11.0",
    "react": "^18.3.1"
  }
}`}, []int{3}, `type Item = { amount: string };
export function cartTotal(items: Item[]) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"p04_monorepo_root_next_web_vite", "packages/web/src/pages/api/cart.ts", []string{""}, map[string]string{"packages/web": `{"private": true, "type": "module", "dependencies": {"react": "^18.3.1", "react-dom": "^18.3.1"}, "devDependencies": {"vite": "^5.4.0", "typescript": "^5.5.0"}}`}, []int{3}, `type Item = { amount: string };
export function cartTotal(items: Item[]) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"p05_pkg_above_root", "web/src/pages/api/cart.ts", []string{""}, nil, []int{3}, `type Item = { amount: string };
export function cartTotal(items: Item[]) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"p06_no_package_json", "pages/api/cart.ts", nil, nil, []int{3}, `type Item = { amount: string };
export function cartTotal(items: Item[]) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"p07_bad_package_json", "pages/api/cart.ts", nil, map[string]string{"": `{ "dependencies": { "next": "15" }, }`}, []int{3}, `type Item = { amount: string };
export function cartTotal(items: Item[]) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"p08_next_peer_only", "pages/api/cart.ts", nil, map[string]string{"": `{
  "private": true,
  "peerDependencies": {
    "next": "15"
  }
}`}, []int{3}, `type Item = { amount: string };
export function cartTotal(items: Item[]) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"p09_next_private_folder_route", "src/app/shop/_lib/route.ts", []string{""}, nil, nil, `type Item = { amount: string };
export function cartTotal(items: Item[]) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"p10_next_feature_pages_api", "src/features/pages/api/cart.ts", []string{""}, nil, []int{3}, `type Item = { amount: string };
export function cartTotal(items: Item[]) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"p11_route_tsx_next_client", "app/cart/route.tsx", []string{""}, nil, []int{3}, `type Item = { amount: string };
export function cartTotal(items: Item[]) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"p12_routes_ts_next", "app/cart/routes.ts", []string{""}, nil, []int{3}, `type Item = { amount: string };
export function cartTotal(items: Item[]) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"p13_pages_apix_next", "pages/apix/cart.ts", []string{""}, nil, []int{3}, `type Item = { amount: string };
export function cartTotal(items: Item[]) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"p14_mypages_api_next", "src/mypages/api/cart.ts", []string{""}, nil, []int{3}, `type Item = { amount: string };
export function cartTotal(items: Item[]) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"p15_next_string_dep_name", "pages/api/cart.ts", nil, map[string]string{"": `{
  "private": true,
  "dependencies": {
    "next-auth": "4",
    "nextjs-toploader": "1"
  }
}`}, []int{3}, `type Item = { amount: string };
export function cartTotal(items: Item[]) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"r01_lazy_pages_import", "src/App.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "dependencies": {
    "react": "^18.3.1",
    "react-dom": "^18.3.1"
  },
  "devDependencies": {
    "vite": "^5.4.0",
    "typescript": "^5.5.0"
  }
}`}, []int{6}, `import { lazy } from 'react';
const AdminPage = lazy(() => import('@/pages/admin'));
const WeeklyPage = lazy(() => import("@/pages/weekly"));
type Item = { amount: string };
export function cartTotal(items: Item[]) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"r02_typeof_import_handler", "src/lib/cart.ts", []string{""}, nil, []int{4}, `const handler = {} as typeof import('../app/page.js');
type Item = { amount: string };
export function cartTotal(items: Item[]) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"r03_tailwind_jsdoc_import", "src/lib/cart.js", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "dependencies": {
    "react": "^18.3.1",
    "react-dom": "^18.3.1"
  },
  "devDependencies": {
    "vite": "^5.4.0",
    "typescript": "^5.5.0"
  }
}`}, []int{4}, `/** @type {import('tailwindcss').Config} */
export const cfg = {};
export function cartTotal(items) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"r04_dynamic_chart_then", "src/lib/cart.ts", []string{""}, nil, []int{6}, `'use client';
import dynamic from 'next/dynamic';
export const Chart = dynamic(() => import('@/components/charts/Profit').then(m => ({ default: m.Profit })), { ssr: false });
type Item = { amount: string };
export function cartTotal(items: Item[]) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"r05_playwright_type_param", "src/lib/cart.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "dependencies": {
    "react": "^18.3.1",
    "react-dom": "^18.3.1"
  },
  "devDependencies": {
    "vite": "^5.4.0",
    "typescript": "^5.5.0"
  }
}`}, []int{4}, `export function attach(page: import('@playwright/test').Page) { return page; }
type Item = { amount: string };
export function cartTotal(items: Item[]) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"s01_shebang_deno", "tools/sum.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module"
}`}, nil, `#!/usr/bin/env -S deno run --allow-read
type Lot = { price: number; count: number };
const lots: Lot[] = [];
const fee = 0.05;
const revenue = lots.reduce((s, lot) => s + lot.price * lot.count * (1 - fee), 0);
`},
		{"s02_shebang_after_bom", "tools/sum.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module"
}`}, []int{5}, "\ufeff#!/usr/bin/env node\ntype Lot = { price: number; count: number };\nconst lots: Lot[] = [];\nconst fee = 0.05;\nconst revenue = lots.reduce((s, lot) => s + lot.price * lot.count * (1 - fee), 0);\n"},
		{"s03_shebang_space", "tools/sum.js", nil, map[string]string{"": `{
  "private": true,
  "type": "module"
}`}, nil, `#! /usr/bin/node
const lots = [];
const fee = 0.05;
const revenue = lots.reduce((s, lot) => s + lot.price * lot.count * (1 - fee), 0);
`},
		{"s04_shebang_crlf_mjs", "tools/sum.mjs", nil, map[string]string{"": `{
  "private": true,
  "type": "module"
}`}, nil, "#!/usr/bin/env node\r\nconst lots = [];\r\nconst fee = 0.05;\r\nconst revenue = lots.reduce((s, lot) => s + lot.price * lot.count * (1 - fee), 0);\r\n"},
		{"s05_shebang_html_template", "tools/invoice.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module"
}`}, []int{5}, "#!/usr/bin/env node\ntype Lot = { price: number; count: number };\nconst lots: Lot[] = [];\nconst fee = 0.05;\nconst revenue = lots.reduce((s, lot) => s + lot.price * lot.count * (1 - fee), 0);\nconst html = `<table><tr><td>${revenue}</td></tr></table><br/>`;\nconsole.log(html);\n"},
		{"s06_shebang_regex_slash_gt", "tools/strip.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module"
}`}, []int{5}, `#!/usr/bin/env node
type Lot = { price: number; count: number };
const lots: Lot[] = [];
const fee = 0.05;
const revenue = lots.reduce((s, lot) => s + lot.price * lot.count * (1 - fee), 0);
const clean = (s: string) => s.replace(/<\/?b>|\/>/g, '');
console.log(clean(String(revenue)));
`},
		{"s07_shebang_html_string_concat", "tools/invoice.js", nil, map[string]string{"": `{
  "private": true,
  "type": "module"
}`}, []int{4}, `#!/usr/bin/env node
const lots = [];
const fee = 0.05;
const revenue = lots.reduce((s, lot) => s + lot.price * lot.count * (1 - fee), 0);
console.log('<p>' + revenue + '</p>' + "<hr/>");
`},
		{"s08_shebang_lt_regex_compare", "tools/cmp.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module"
}`}, []int{5}, `#!/usr/bin/env node
type Lot = { price: number; count: number };
const lots: Lot[] = [];
const fee = 0.05;
const revenue = lots.reduce((s, lot) => s + lot.price * lot.count * (1 - fee), 0);
const a = 1, b = 2;
console.log(a </x/.source.length ? b : a);
`},
		{"s10_import_no_spaces", "scripts/sum.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module"
}`}, nil, `import{readFileSync}from"node:fs";
type Lot = { price: number; count: number };
const lots: Lot[] = [];
const fee = 0.05;
const revenue = lots.reduce((s, lot) => s + lot.price * lot.count * (1 - fee), 0);
`},
		{"s11_default_from_no_space", "scripts/sum.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module"
}`}, nil, `import fs from'node:fs';
type Lot = { price: number; count: number };
const lots: Lot[] = [];
const fee = 0.05;
const revenue = lots.reduce((s, lot) => s + lot.price * lot.count * (1 - fee), 0);
`},
		{"s12_star_no_space", "scripts/sum.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module"
}`}, nil, `import*as os from 'node:os';
type Lot = { price: number; count: number };
const lots: Lot[] = [];
const fee = 0.05;
const revenue = lots.reduce((s, lot) => s + lot.price * lot.count * (1 - fee), 0);
`},
		{"s13_require_template", "scripts/sum.js", nil, map[string]string{"": `{
  "private": true
}`}, nil, "const fs = require(`node:fs`);\nconst lots = [];\nconst fee = 0.05;\nconst revenue = lots.reduce((s, lot) => s + lot.price * lot.count * (1 - fee), 0);\n"},
		{"s14_dynamic_import_template", "scripts/sum.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module"
}`}, []int{5}, "const fs = await import(`node:fs`);\ntype Lot = { price: number; count: number };\nconst lots: Lot[] = [];\nconst fee = 0.05;\nconst revenue = lots.reduce((s, lot) => s + lot.price * lot.count * (1 - fee), 0);\n"},
		{"s15_require_spaces", "scripts/sum.js", nil, map[string]string{"": `{
  "private": true
}`}, nil, `const fs = require ( 'node:fs' );
const lots = [];
const fee = 0.05;
const revenue = lots.reduce((s, lot) => s + lot.price * lot.count * (1 - fee), 0);
`},
		{"s16_import_comment_in_clause", "scripts/sum.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module"
}`}, nil, `import { /* sync */ readFileSync as read } from 'node:fs';
type Lot = { price: number; count: number };
const lots: Lot[] = [];
const fee = 0.05;
const revenue = lots.reduce((s, lot) => s + lot.price * lot.count * (1 - fee), 0);
`},
		{"s17_dynamic_import_webpack_comment", "scripts/sum.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module"
}`}, []int{5}, `const fs = await import(/* webpackIgnore: true */ 'node:fs');
type Lot = { price: number; count: number };
const lots: Lot[] = [];
const fee = 0.05;
const revenue = lots.reduce((s, lot) => s + lot.price * lot.count * (1 - fee), 0);
`},
		{"s18_export_star_from_node", "scripts/sum.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module"
}`}, []int{5}, `export * from 'node:path';
type Lot = { price: number; count: number };
const lots: Lot[] = [];
const fee = 0.05;
const revenue = lots.reduce((s, lot) => s + lot.price * lot.count * (1 - fee), 0);
`},
		{"s19_export_named_from_node", "scripts/sum.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module"
}`}, []int{5}, `export { readFileSync } from 'node:fs';
type Lot = { price: number; count: number };
const lots: Lot[] = [];
const fee = 0.05;
const revenue = lots.reduce((s, lot) => s + lot.price * lot.count * (1 - fee), 0);
`},
		{"s20_string_named_import", "scripts/sum.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module"
}`}, []int{5}, `import { "readFileSync" as rf } from 'node:fs';
type Lot = { price: number; count: number };
const lots: Lot[] = [];
const fee = 0.05;
const revenue = lots.reduce((s, lot) => s + lot.price * lot.count * (1 - fee), 0);
`},
		{"s21_import_with_attributes", "scripts/sum.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module"
}`}, nil, `import cfg from './cfg.json' with { type: 'json' };
import { argv } from 'node:process';
type Lot = { price: number; count: number };
const lots: Lot[] = [];
const fee = 0.05;
const revenue = lots.reduce((s, lot) => s + lot.price * lot.count * (1 - fee), 0);
`},
		{"s22_import_after_long_header", "scripts/sum.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module"
}`}, []int{47}, `/**
 * header line
 * header line
 * header line
 * header line
 * header line
 * header line
 * header line
 * header line
 * header line
 * header line
 * header line
 * header line
 * header line
 * header line
 * header line
 * header line
 * header line
 * header line
 * header line
 * header line
 * header line
 * header line
 * header line
 * header line
 * header line
 * header line
 * header line
 * header line
 * header line
 * header line
 * header line
 * header line
 * header line
 * header line
 * header line
 * header line
 * header line
 * header line
 * header line
 * header line
 */
type Lot = { price: number; count: number };
const lots: Lot[] = [];
const fee = 0.05;
import { env } from 'node:process';
const revenue = lots.reduce((s, lot) => s + lot.price * lot.count * (1 - fee), 0);
`},
		{"s23_type_then_default_type_named", "scripts/sum.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module"
}`}, nil, `import type, { readFileSync } from 'node:fs';
type Lot = { price: number; count: number };
const lots: Lot[] = [];
const fee = 0.05;
const revenue = lots.reduce((s, lot) => s + lot.price * lot.count * (1 - fee), 0);
`},
		{"s24_import_equals_node", "scripts/sum.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module"
}`}, nil, `import cp = require('node:child_process');
type Lot = { price: number; count: number };
const lots: Lot[] = [];
const fee = 0.05;
const revenue = lots.reduce((s, lot) => s + lot.price * lot.count * (1 - fee), 0);
`},
		{"s25_require_then_member", "scripts/sum.cjs", nil, map[string]string{"": `{
  "private": true
}`}, nil, `const read = require('node:fs').readFileSync;
const lots = [];
const fee = 0.05;
const revenue = lots.reduce((s, lot) => s + lot.price * lot.count * (1 - fee), 0);
`},
		{"s30_express_default_named", "server/app.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module"
}`}, nil, `import express, { Router } from 'express';
type Lot = { price: number; count: number };
const lots: Lot[] = [];
const fee = 0.05;
const revenue = lots.reduce((s, lot) => s + lot.price * lot.count * (1 - fee), 0);
export const r = Router();
`},
		{"s31_mysql2_promise_require", "server/db.js", nil, map[string]string{"": `{
  "private": true
}`}, nil, `const mysql = require('mysql2/promise');
const lots = [];
const fee = 0.05;
const revenue = lots.reduce((s, lot) => s + lot.price * lot.count * (1 - fee), 0);
`},
		{"s32_better_sqlite3_default", "server/db.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module"
}`}, nil, `import Database from "better-sqlite3";
type Lot = { price: number; count: number };
const lots: Lot[] = [];
const fee = 0.05;
const revenue = lots.reduce((s, lot) => s + lot.price * lot.count * (1 - fee), 0);
`},
		{"s33_server_only_require", "lib/price.js", nil, map[string]string{"": `{
  "private": true
}`}, nil, `require('server-only');
const lots = [];
const fee = 0.05;
const revenue = lots.reduce((s, lot) => s + lot.price * lot.count * (1 - fee), 0);
`},
		{"s34_next_server_js_ext", "middleware.ts", []string{""}, nil, nil, `import { NextResponse } from 'next/server.js';
type Lot = { price: number; count: number };
const lots: Lot[] = [];
const fee = 0.05;
const revenue = lots.reduce((s, lot) => s + lot.price * lot.count * (1 - fee), 0);
export function middleware() { return NextResponse.next(); }
`},
		{"s35_next_headers_lib", "lib/session.ts", []string{""}, nil, nil, `import { cookies } from "next/headers";
type Lot = { price: number; count: number };
const lots: Lot[] = [];
const fee = 0.05;
const revenue = lots.reduce((s, lot) => s + lot.price * lot.count * (1 - fee), 0);
export const c = cookies;
`},
		{"s36_koa_dynamic", "server/app.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module"
}`}, []int{5}, `const { default: Koa } = await import('koa');
type Lot = { price: number; count: number };
const lots: Lot[] = [];
const fee = 0.05;
const revenue = lots.reduce((s, lot) => s + lot.price * lot.count * (1 - fee), 0);
`},
		{"s37_fastify_subpath", "server/app.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module"
}`}, nil, `import fastify from 'fastify/fastify.js';
type Lot = { price: number; count: number };
const lots: Lot[] = [];
const fee = 0.05;
const revenue = lots.reduce((s, lot) => s + lot.price * lot.count * (1 - fee), 0);
`},
		{"s38_pg_import_equals", "server/db.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module"
}`}, nil, `import pg = require('pg');
type Lot = { price: number; count: number };
const lots: Lot[] = [];
const fee = 0.05;
const revenue = lots.reduce((s, lot) => s + lot.price * lot.count * (1 - fee), 0);
`},
		{"s39_pg_mixed_type_value", "server/db.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module"
}`}, nil, `import { type PoolConfig, Pool } from 'pg';
type Lot = { price: number; count: number };
const lots: Lot[] = [];
const fee = 0.05;
const revenue = lots.reduce((s, lot) => s + lot.price * lot.count * (1 - fee), 0);
`},
		{"s40_use_server_dq_nosemi", "app/actions.ts", []string{""}, nil, nil, `"use server"

// actions
type Item = { amount: string };
export async function cartTotal(items: Item[]) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"s41_use_strict_server_same_line", "lib/actions.js", []string{""}, nil, nil, `/* (c) shop */ 'use strict'; 'use server';
export async function cartTotal(items) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"s42_use_server_crlf", "app/actions.ts", []string{""}, nil, nil, "'use server';\r\ntype Item = { amount: string };\r\nexport async function cartTotal(items: Item[]) {\r\n  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);\r\n  return total;\r\n}\r\n"},
		{"s50_pages_api_js", "pages/api/checkout.js", []string{""}, nil, nil, `export default function handler(req, res) {
  const items = req.body.items;
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  res.json({ total });
}
`},
		{"s51_src_pages_api_dynamic", "src/pages/api/orders/[id].ts", []string{""}, nil, nil, `type Item = { amount: string };
export default function handler(req: any, res: any) {
  const items: Item[] = req.body;
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  res.json({ total });
}
`},
		{"s52_app_group_catchall_route", "src/app/(shop)/api/[...slug]/route.js", []string{""}, nil, nil, `export async function POST(req) {
  const { items } = await req.json();
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return Response.json({ total });
}
`},
		{"s53_next_in_dev_deps", "app/api/total/route.ts", []string{""}, nil, nil, `type Item = { amount: string };
export async function POST(req: Request) {
  const items: Item[] = await req.json();
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return Response.json({ total });
}
`},
		{"s54_monorepo_nested_next", "apps/shop/pages/api/total.ts", []string{"apps/shop"}, map[string]string{"": `{
  "private": true,
  "workspaces": [
    "apps/*"
  ]
}`}, nil, `type Item = { amount: string };
export default function handler(req: any, res: any) {
  const items: Item[] = req.body;
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  res.json({ total });
}
`},
		{"s55_next_root_route", "app/route.ts", []string{""}, nil, nil, `type Item = { amount: string };
export async function GET() {
  const items: Item[] = [];
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return Response.json({ total });
}
`},
		{"v_b01_vite_node_polyfill_buffer", "src/lib/wallet.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "dependencies": {
    "react": "^18.3.1",
    "react-dom": "^18.3.1",
    "ethers": "^6.13.0"
  },
  "devDependencies": {
    "vite": "^5.4.0",
    "vite-plugin-node-polyfills": "^0.22.0"
  }
}`}, nil, `import { Buffer } from 'node:buffer';
type Item = { amount: string };
export function cartTotal(items: Item[]) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
export const hex = (s: string) => Buffer.from(s).toString('hex');
`},
		{"v_b02_electron_renderer_node_fs", "src/renderer/cart.ts", nil, map[string]string{"": `{
  "private": true,
  "main": "main.js",
  "devDependencies": {
    "electron": "^32.0.0",
    "vite": "^5.4.0"
  }
}`}, nil, `import { readFileSync } from 'node:fs';
type Item = { amount: string };
export function cartTotal(items: Item[]) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"v_b03_jsx_underscore_component", "pages/total.tsx", []string{""}, nil, []int{6}, `import { readFile } from 'node:fs/promises';
const _Row = (p: { children: unknown }) => p.children;
type Item = { amount: string };
export async function getStaticProps() { return { props: { items: JSON.parse(await readFile('i.json', 'utf8')) } }; }
export default function Total({ items }: { items: Item[] }) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return <_Row>{total}</_Row>;
}
`},
		{"v_b04_jsx_closing_space", "pages/total.tsx", []string{""}, nil, []int{5}, `import { readFile } from 'node:fs/promises';
type Item = { amount: string };
export async function getStaticProps() { return { props: { items: JSON.parse(await readFile('i.json', 'utf8')) } }; }
export default function Total({ items }: { items: Item[] }) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return <p>{total}</ p>;
}
`},
		{"v_b05_next_page_create_element", "pages/total.ts", []string{""}, nil, nil, `import { readFile } from 'node:fs/promises';
import { createElement } from 'react';
type Item = { amount: string };
export async function getStaticProps() { return { props: { items: JSON.parse(await readFile('i.json', 'utf8')) } }; }
export default function Total({ items }: { items: Item[] }) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return createElement('p', null, total);
}
`},
		{"v_b06_vite_isomorphic_shared_crypto", "src/shared/price.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "dependencies": {
    "react": "^18.3.1",
    "react-dom": "^18.3.1"
  },
  "devDependencies": {
    "vite": "^5.4.0",
    "typescript": "^5.5.0"
  }
}`}, nil, `import * as crypto from 'node:crypto';
export const id = () => crypto.randomUUID?.();
type Item = { amount: string };
export function cartTotal(items: Item[]) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"v_b07_client_hook_next_navigation", "hooks/useCart.ts", []string{""}, nil, []int{5}, `'use client';
import { useSearchParams } from 'next/navigation';
type Item = { amount: string };
export function cartTotal(items: Item[]) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"v_b08_server_action_imported_type_only", "lib/cart.ts", []string{""}, nil, []int{5}, `import type { checkout } from '../app/actions';
import type { cookies } from 'next/headers';
type Item = { amount: string };
export function cartTotal(items: Item[]) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"v_f01_regex_dquote_then_string_require", "src/lib/cart.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "dependencies": {
    "react": "^18.3.1",
    "react-dom": "^18.3.1"
  },
  "devDependencies": {
    "vite": "^5.4.0",
    "typescript": "^5.5.0"
  }
}`}, []int{4}, `const re = /"/g; const hint = "require('node:fs')";
type Item = { amount: string };
export function cartTotal(items: Item[]) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"v_f02_regex_squote_then_string_import", "src/lib/cart.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "dependencies": {
    "react": "^18.3.1",
    "react-dom": "^18.3.1"
  },
  "devDependencies": {
    "vite": "^5.4.0",
    "typescript": "^5.5.0"
  }
}`}, []int{4}, `const esc = (s: string) => s.replace(/'/g, '&#39;'); const doc = "import x from 'express'";
type Item = { amount: string };
export function cartTotal(items: Item[]) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"v_f03_member_space_require", "src/lib/cart.js", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "dependencies": {
    "react": "^18.3.1",
    "react-dom": "^18.3.1"
  },
  "devDependencies": {
    "vite": "^5.4.0",
    "typescript": "^5.5.0"
  }
}`}, []int{5}, `const loader = { require: (m) => m };
loader. require('pg');
const lots = [];
const fee = 0.05;
const revenue = lots.reduce((s, lot) => s + lot.price * lot.count * (1 - fee), 0);
`},
		{"v_f04_computed_require", "src/lib/cart.js", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "dependencies": {
    "react": "^18.3.1",
    "react-dom": "^18.3.1"
  },
  "devDependencies": {
    "vite": "^5.4.0",
    "typescript": "^5.5.0"
  }
}`}, []int{5}, `const w = globalThis;
const db = w['require']?.('pg');
const lots = [];
const fee = 0.05;
const revenue = lots.reduce((s, lot) => s + lot.price * lot.count * (1 - fee), 0);
`},
		{"v_f05_electron_window_require", "src/renderer/cart.js", nil, map[string]string{"": `{
  "private": true,
  "main": "main.js",
  "devDependencies": {
    "electron": "^32.0.0",
    "vite": "^5.4.0"
  }
}`}, []int{4}, `const { ipcRenderer } = window.require('electron');
const lots = [];
const fee = 0.05;
const revenue = lots.reduce((s, lot) => s + lot.price * lot.count * (1 - fee), 0);
`},
		{"v_f06_use_server_text_in_error", "lib/cart.ts", []string{""}, nil, []int{4}, `const hint = 'add "use server" on top';
type Item = { amount: string };
export function cartTotal(items: Item[]) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"v_f07_use_server_after_use_client", "lib/cart.ts", []string{""}, nil, []int{5}, `'use client';
const x = 'use server';
type Item = { amount: string };
export function cartTotal(items: Item[]) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"v_f08_import_meta_resolve_node", "src/lib/cart.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "dependencies": {
    "react": "^18.3.1",
    "react-dom": "^18.3.1"
  },
  "devDependencies": {
    "vite": "^5.4.0",
    "typescript": "^5.5.0"
  }
}`}, []int{4}, `const u = import.meta.resolve?.('node:fs');
type Item = { amount: string };
export function cartTotal(items: Item[]) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"v_f09_jsdoc_example_require", "src/lib/cart.js", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "dependencies": {
    "react": "^18.3.1",
    "react-dom": "^18.3.1"
  },
  "devDependencies": {
    "vite": "^5.4.0",
    "typescript": "^5.5.0"
  }
}`}, []int{7}, `/**
 * @example
 *   const fs = require('node:fs');
 */
const lots = [];
const fee = 0.05;
const revenue = lots.reduce((s, lot) => s + lot.price * lot.count * (1 - fee), 0);
`},
		{"v_f10_template_text_require", "src/lib/snippet.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "dependencies": {
    "react": "^18.3.1",
    "react-dom": "^18.3.1"
  },
  "devDependencies": {
    "vite": "^5.4.0",
    "typescript": "^5.5.0"
  }
}`}, []int{7}, "export const code = `\nconst app = require('express')();\nimport pg from 'pg';\n`;\ntype Item = { amount: string };\nexport function cartTotal(items: Item[]) {\n  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);\n  return total;\n}\n"},
		{"v_f11_string_concat_module", "src/lib/cart.js", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "dependencies": {
    "react": "^18.3.1",
    "react-dom": "^18.3.1"
  },
  "devDependencies": {
    "vite": "^5.4.0",
    "typescript": "^5.5.0"
  }
}`}, []int{4}, `const name = 'node:' + 'fs';
const lots = [];
const fee = 0.05;
const revenue = lots.reduce((s, lot) => s + lot.price * lot.count * (1 - fee), 0);
`},
		{"v_f12_type_import_newline_specifier", "src/lib/cart.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "dependencies": {
    "react": "^18.3.1",
    "react-dom": "^18.3.1"
  },
  "devDependencies": {
    "vite": "^5.4.0",
    "typescript": "^5.5.0"
  }
}`}, []int{7}, `import {
  type
  Request,
} from 'express';
type Item = { amount: string };
export function cartTotal(items: Item[]) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"v_f13_empty_braces_import", "src/lib/cart.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "dependencies": {
    "react": "^18.3.1",
    "react-dom": "^18.3.1"
  },
  "devDependencies": {
    "vite": "^5.4.0",
    "typescript": "^5.5.0"
  }
}`}, []int{4}, `import {} from 'express';
type Item = { amount: string };
export function cartTotal(items: Item[]) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"v_f14_declare_module_express", "src/types/cart.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "dependencies": {
    "react": "^18.3.1",
    "react-dom": "^18.3.1"
  },
  "devDependencies": {
    "vite": "^5.4.0",
    "typescript": "^5.5.0"
  }
}`}, []int{4}, `declare module 'express' { interface Request { user?: string } }
type Item = { amount: string };
export function cartTotal(items: Item[]) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"v_f15_triple_slash_reference_node", "src/lib/cart.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "dependencies": {
    "react": "^18.3.1",
    "react-dom": "^18.3.1"
  },
  "devDependencies": {
    "vite": "^5.4.0",
    "typescript": "^5.5.0"
  }
}`}, []int{4}, `/// <reference types="node" />
type Item = { amount: string };
export function cartTotal(items: Item[]) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"v_j01_express_jsx_js", "server/ssr.jsx", nil, map[string]string{"": `{
  "private": true
}`}, []int{4}, `const express = require('express');
const lots = [];
const fee = 0.05;
const revenue = lots.reduce((s, lot) => s + lot.price * lot.count * (1 - fee), 0);
const html = <p>{revenue}</p>;
`},
		{"v_j02_use_server_jsx_member_tag", "app/actions.tsx", []string{""}, nil, []int{4}, `'use server';
type Item = { amount: string };
export function cartTotal(items: Item[]) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
export const Badge = () => <motion.span>ok</motion.span>;
`},
		{"v_j03_pages_api_with_jsx_comment", "pages/api/cart.ts", []string{""}, nil, []int{5}, `// returns <Cart/> props
type Lot = { price: number; count: number };
const lots: Lot[] = [];
const fee = 0.05;
const revenue = lots.reduce((s, lot) => s + lot.price * lot.count * (1 - fee), 0);
`},
		{"v_p01_astro_src_pages_api", "src/pages/api/cart.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "dependencies": {
    "astro": "^4.15.0"
  }
}`}, []int{4}, `type Lot = { price: number; count: number };
const lots: Lot[] = [];
const fee = 0.05;
const revenue = lots.reduce((s, lot) => s + lot.price * lot.count * (1 - fee), 0);
`},
		{"v_p02_next_only_in_workspace_root", "apps/web/pages/api/cart.ts", []string{""}, nil, []int{4}, `type Lot = { price: number; count: number };
const lots: Lot[] = [];
const fee = 0.05;
const revenue = lots.reduce((s, lot) => s + lot.price * lot.count * (1 - fee), 0);
`},
		{"v_p03_next_optional_dep", "pages/api/cart.ts", nil, map[string]string{"": `{
  "private": true,
  "optionalDependencies": {
    "next": "15.0.3"
  }
}`}, []int{4}, `type Lot = { price: number; count: number };
const lots: Lot[] = [];
const fee = 0.05;
const revenue = lots.reduce((s, lot) => s + lot.price * lot.count * (1 - fee), 0);
`},
		{"v_p04_next_null_dep", "pages/api/cart.ts", nil, map[string]string{"": `{
  "private": true,
  "dependencies": {
    "next": null
  }
}`}, []int{4}, `type Lot = { price: number; count: number };
const lots: Lot[] = [];
const fee = 0.05;
const revenue = lots.reduce((s, lot) => s + lot.price * lot.count * (1 - fee), 0);
`},
		{"v_p05_rundir_web_pkg_above", "web/pages/api/cart.ts", []string{""}, nil, []int{4}, `type Lot = { price: number; count: number };
const lots: Lot[] = [];
const fee = 0.05;
const revenue = lots.reduce((s, lot) => s + lot.price * lot.count * (1 - fee), 0);
`},
		{"v_p06_storybook_pages_api_vite", "src/stories/pages/api/cart.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "dependencies": {
    "react": "^18.3.1",
    "react-dom": "^18.3.1"
  },
  "devDependencies": {
    "vite": "^5.4.0",
    "typescript": "^5.5.0"
  }
}`}, []int{4}, `type Lot = { price: number; count: number };
const lots: Lot[] = [];
const fee = 0.05;
const revenue = lots.reduce((s, lot) => s + lot.price * lot.count * (1 - fee), 0);
`},
		{"v_p07_next_app_route_mts", "app/api/cart/route.mts", []string{""}, nil, []int{4}, `type Lot = { price: number; count: number };
const lots: Lot[] = [];
const fee = 0.05;
const revenue = lots.reduce((s, lot) => s + lot.price * lot.count * (1 - fee), 0);
`},
		{"v_p08_src_pages_api_when_root_pages pages/index.tsx", "pages/index.tsx", []string{""}, nil, nil, `export default function Home() { return <p />; }
`},
		{"v_p08_src_pages_api_when_root_pages src/pages/api/client.ts", "src/pages/api/client.ts", []string{""}, nil, nil, `type Lot = { price: number; count: number };
const lots: Lot[] = [];
const fee = 0.05;
const revenue = lots.reduce((s, lot) => s + lot.price * lot.count * (1 - fee), 0);
`},
		{"v_p09_next_dep_route_named_dir", "app/route.ts/index.ts", []string{""}, nil, []int{4}, `type Lot = { price: number; count: number };
const lots: Lot[] = [];
const fee = 0.05;
const revenue = lots.reduce((s, lot) => s + lot.price * lot.count * (1 - fee), 0);
`},
		{"v_p10_package_json_bom", "pages/api/cart.ts", nil, map[string]string{"": "\ufeff{\"private\": true, \"dependencies\": {\"next\": \"15.0.3\", \"react\": \"^19.0.0\", \"react-dom\": \"^19.0.0\"}}"}, []int{4}, `type Lot = { price: number; count: number };
const lots: Lot[] = [];
const fee = 0.05;
const revenue = lots.reduce((s, lot) => s + lot.price * lot.count * (1 - fee), 0);
`},
		{"v_s01_require_in_template_expr", "tools/eol.js", nil, map[string]string{"": `{
  "private": true
}`}, []int{4}, "const line = `${require('node:os').EOL}`;\nconst lots = [];\nconst fee = 0.05;\nconst revenue = lots.reduce((s, lot) => s + lot.price * lot.count * (1 - fee), 0);\n"},
		{"v_s02_require_newline_paren", "tools/sum.js", nil, map[string]string{"": `{
  "private": true
}`}, nil, `const fs = require
(
  'node:fs'
);
const lots = [];
const fee = 0.05;
const revenue = lots.reduce((s, lot) => s + lot.price * lot.count * (1 - fee), 0);
`},
		{"v_s03_import_newlines_everywhere", "tools/sum.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module"
}`}, nil, `import
  fs
from
  'node:fs';
type Lot = { price: number; count: number };
const lots: Lot[] = [];
const fee = 0.05;
const revenue = lots.reduce((s, lot) => s + lot.price * lot.count * (1 - fee), 0);
`},
		{"v_s04_export_import_equals", "tools/sum.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module"
}`}, nil, `export import fs = require('node:fs');
type Lot = { price: number; count: number };
const lots: Lot[] = [];
const fee = 0.05;
const revenue = lots.reduce((s, lot) => s + lot.price * lot.count * (1 - fee), 0);
`},
		{"v_s05_fastify_require_called", "server/app.js", nil, map[string]string{"": `{
  "private": true
}`}, []int{4}, `const app = require('fastify')({ logger: true });
const lots = [];
const fee = 0.05;
const revenue = lots.reduce((s, lot) => s + lot.price * lot.count * (1 - fee), 0);
`},
		{"v_s06_default_and_namespace", "tools/sum.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module"
}`}, nil, `import fsDefault, * as fsAll from 'node:fs';
type Lot = { price: number; count: number };
const lots: Lot[] = [];
const fee = 0.05;
const revenue = lots.reduce((s, lot) => s + lot.price * lot.count * (1 - fee), 0);
`},
		{"v_s07_use_server_after_bom", "app/actions.ts", []string{""}, nil, nil, "\ufeff'use server';\ntype Item = { amount: string };\nexport function cartTotal(items: Item[]) {\n  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);\n  return total;\n}\n"},
		{"v_s08_node_import_after_bom", "tools/sum.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module"
}`}, nil, "\ufeffimport { argv } from 'node:process';\ntype Lot = { price: number; count: number };\nconst lots: Lot[] = [];\nconst fee = 0.05;\nconst revenue = lots.reduce((s, lot) => s + lot.price * lot.count * (1 - fee), 0);\n"},
		{"v_s09_server_only_after_type_import", "lib/cart.ts", []string{""}, nil, nil, `import type { NextRequest } from 'next/server';
import "server-only";
type Item = { amount: string };
export function cartTotal(items: Item[]) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"v_s10_express_with_type_query", "server/app.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module"
}`}, nil, `import express from 'express';
export type ReactNs = typeof import('react');
type Lot = { price: number; count: number };
const lots: Lot[] = [];
const fee = 0.05;
const revenue = lots.reduce((s, lot) => s + lot.price * lot.count * (1 - fee), 0);
`},
		{"v_s11_node_import_after_regex_quote", "tools/sum.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module"
}`}, []int{6}, `const quote = /'/g;
import { readFileSync } from 'node:fs';
type Lot = { price: number; count: number };
const lots: Lot[] = [];
const fee = 0.05;
const revenue = lots.reduce((s, lot) => s + lot.price * lot.count * (1 - fee), 0);
`},
		{"v_s12_create_element_express_no_jsx", "server/ssr.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module"
}`}, nil, `import express from 'express';
import { createElement } from 'react';
type Lot = { price: number; count: number };
const lots: Lot[] = [];
const fee = 0.05;
const revenue = lots.reduce((s, lot) => s + lot.price * lot.count * (1 - fee), 0);
export const page = createElement('p', null, revenue);
`},
		{"v_s13_pg_subpath_require_destructure", "server/db.js", nil, map[string]string{"": `{
  "private": true
}`}, nil, `const { Pool } = require('pg/lib/index.js');
const lots = [];
const fee = 0.05;
const revenue = lots.reduce((s, lot) => s + lot.price * lot.count * (1 - fee), 0);
`},
		{"v_s14_use_server_tabs_semicolon_space", "app/actions.ts", []string{""}, nil, nil, `	'use server' ;
type Item = { amount: string };
export function cartTotal(items: Item[]) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"v_s15_next_route_rundir_subproject", "apps/web/src/app/api/cart/route.ts", []string{"apps/web"}, nil, nil, `type Lot = { price: number; count: number };
const lots: Lot[] = [];
const fee = 0.05;
const revenue = lots.reduce((s, lot) => s + lot.price * lot.count * (1 - fee), 0);
`},
		{"v_s16_next_route_group_monorepo_js", "apps/admin/app/(admin)/api/[id]/route.js", []string{"apps/admin"}, map[string]string{"": `{"private": true, "workspaces": ["apps/*"]}`}, nil, `const lots = [];
const fee = 0.05;
const revenue = lots.reduce((s, lot) => s + lot.price * lot.count * (1 - fee), 0);
`},
		{"v_s17_pages_api_deep_helper", "src/pages/api/_lib/price.ts", []string{""}, nil, nil, `type Lot = { price: number; count: number };
const lots: Lot[] = [];
const fee = 0.05;
const revenue = lots.reduce((s, lot) => s + lot.price * lot.count * (1 - fee), 0);
`},
		{"v_s18_mysql2_import_with_comment_before", "server/db.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module"
}`}, nil, `/* db */ import mysql from 'mysql2/promise'; // pool
type Lot = { price: number; count: number };
const lots: Lot[] = [];
const fee = 0.05;
const revenue = lots.reduce((s, lot) => s + lot.price * lot.count * (1 - fee), 0);
`},
		{"w_b01_cra_util_bare_crypto_buffer", "src/utils/price.js", nil, map[string]string{"": `{
  "private": true,
  "dependencies": {
    "react": "^18.3.1",
    "react-dom": "^18.3.1",
    "react-scripts": "5.0.1"
  }
}`}, []int{4}, `import { Buffer } from 'buffer';
import crypto from 'crypto-browserify';
export function cartTotal(items) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"w_b02_cra_jsx_in_js_with_node_import", "src/Cart.js", nil, map[string]string{"": `{
  "private": true,
  "dependencies": {
    "react": "^18.3.1",
    "react-dom": "^18.3.1",
    "react-scripts": "5.0.1"
  }
}`}, []int{3}, `import { Buffer } from 'node:buffer';
export function cartTotal(items) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
export const Cart = ({ items }) => <div>{cartTotal(items)}</div>;
`},
		{"w_b03_cra_fragment_only_js_with_node_import", "src/Cart.js", nil, map[string]string{"": `{
  "private": true,
  "dependencies": {
    "react": "^18.3.1",
    "react-dom": "^18.3.1",
    "react-scripts": "5.0.1"
  }
}`}, []int{3}, `import { Buffer } from 'node:buffer';
export function cartTotal(items) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
export const Cart = ({ items }) => <>{cartTotal(items)}</>;
`},
		{"w_b04_vite_js_jsx_self_closing_spaced", "src/Cart.js", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "dependencies": {
    "react": "^18.3.1",
    "react-dom": "^18.3.1"
  },
  "devDependencies": {
    "vite": "^5.4.0",
    "typescript": "^5.5.0"
  }
}`}, []int{3}, `import { Buffer } from 'node:buffer';
export function cartTotal(items) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
export const Cart = ({ items }) => <Price value={cartTotal(items)} / >;
`},
		{"w_b05_next_client_hook_server_action_import", "hooks/useCheckout.ts", []string{""}, nil, []int{5}, `'use client';
import { checkout } from '@/app/actions';
type Item = { amount: string };
export function cartTotal(items: Item[]) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"w_b06_next_client_ts_next_server_type_only_value_named", "lib/client.ts", []string{""}, nil, []int{5}, `'use client';
import { type NextRequest } from 'next/server';
type Item = { amount: string };
export function cartTotal(items: Item[]) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"w_b07_vite_web_worker_importScripts", "src/workers/sum.worker.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "dependencies": {
    "react": "^18.3.1",
    "react-dom": "^18.3.1"
  },
  "devDependencies": {
    "vite": "^5.4.0",
    "typescript": "^5.5.0"
  }
}`}, []int{4}, `self.importScripts('/node:fs.js');
type Item = { amount: string };
export function cartTotal(items: Item[]) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"w_f01_private_method_require", "src/lib/sandbox.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "dependencies": {
    "react": "^18.3.1",
    "react-dom": "^18.3.1"
  },
  "devDependencies": {
    "vite": "^5.4.0",
    "typescript": "^5.5.0"
  }
}`}, []int{3}, `type Item = { amount: string };
export function cartTotal(items: Item[]) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
export class Sandbox {
  #require(name: string) { return name; }
  boot() { return this.#require('express'); }
}
`},
		{"w_f02_arrow_regex_backtick_then_snippet", "src/lib/docs.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "dependencies": {
    "react": "^18.3.1",
    "react-dom": "^18.3.1"
  },
  "devDependencies": {
    "vite": "^5.4.0",
    "typescript": "^5.5.0"
  }
}`}, []int{3}, "type Item = { amount: string };\nexport function cartTotal(items: Item[]) {\n  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);\n  return total;\n}\nexport const hasTick = (s: string) => /`/.test(s);\nexport const serverExample = `import express from 'express';\nconst app = express();`;\n"},
		{"w_f03_nested_template_snippet", "src/lib/docs.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "dependencies": {
    "react": "^18.3.1",
    "react-dom": "^18.3.1"
  },
  "devDependencies": {
    "vite": "^5.4.0",
    "typescript": "^5.5.0"
  }
}`}, []int{3}, "type Item = { amount: string };\nexport function cartTotal(items: Item[]) {\n  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);\n  return total;\n}\nexport const example = (ts: boolean) => `${ts ? `// typed` : ''}\nimport { readFileSync } from 'node:fs';\n`;\n"},
		{"w_f04_template_hole_object_braces", "src/lib/docs.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "dependencies": {
    "react": "^18.3.1",
    "react-dom": "^18.3.1"
  },
  "devDependencies": {
    "vite": "^5.4.0",
    "typescript": "^5.5.0"
  }
}`}, []int{3}, "type Item = { amount: string };\nexport function cartTotal(items: Item[]) {\n  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);\n  return total;\n}\nexport const example = `${JSON.stringify({ a: { b: 1 } })}\nconst pg = require('pg');\n`;\n"},
		{"w_f05_string_with_escaped_quote_snippet", "src/lib/docs.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "dependencies": {
    "react": "^18.3.1",
    "react-dom": "^18.3.1"
  },
  "devDependencies": {
    "vite": "^5.4.0",
    "typescript": "^5.5.0"
  }
}`}, []int{3}, `type Item = { amount: string };
export function cartTotal(items: Item[]) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
export const hint = 'write \'import "server-only"\' on top';
`},
		{"w_f06_use_server_as_object_value_first", "lib/modes.ts", []string{""}, nil, []int{4}, `({ mode: 'use server' });
type Item = { amount: string };
export function cartTotal(items: Item[]) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"w_f07_use_server_expression_statement_concat", "lib/modes.ts", []string{""}, nil, []int{4}, `'use ' + 'server';
type Item = { amount: string };
export function cartTotal(items: Item[]) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"w_f08_use_server_after_import_in_client_lib", "lib/cart.ts", []string{""}, nil, []int{5}, `import { z } from 'zod';
'use server';
type Item = { amount: string };
export function cartTotal(items: Item[]) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"w_f09_import_type_default_and_named_type_next_server", "lib/cart.ts", []string{""}, nil, []int{5}, `import type NextServer from 'next/server';
import { type NextRequest, type NextResponse } from 'next/server';
type Item = { amount: string };
export function cartTotal(items: Item[]) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"w_f10_koa_in_regex_and_comment", "src/lib/cart.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "dependencies": {
    "react": "^18.3.1",
    "react-dom": "^18.3.1"
  },
  "devDependencies": {
    "vite": "^5.4.0",
    "typescript": "^5.5.0"
  }
}`}, []int{4}, `const re = /require\('koa'\)/; /* import Koa from 'koa' */
type Item = { amount: string };
export function cartTotal(items: Item[]) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"w_f11_better_sqlite3_method_on_loader", "src/lib/cart.js", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "dependencies": {
    "react": "^18.3.1",
    "react-dom": "^18.3.1"
  },
  "devDependencies": {
    "vite": "^5.4.0",
    "typescript": "^5.5.0"
  }
}`}, []int{4}, `const db = loader.require('better-sqlite3');
const db2 = loader?.require('pg');
export function cartTotal(items) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"w_f12_require_name_suffix_unicode", "src/lib/cart.js", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "dependencies": {
    "react": "^18.3.1",
    "react-dom": "^18.3.1"
  },
  "devDependencies": {
    "vite": "^5.4.0",
    "typescript": "^5.5.0"
  }
}`}, []int{4}, `const db = sandboxrequire('pg');
const db2 = _require('pg');
export function cartTotal(items) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"w_f13_shebang_line_not_first", "src/lib/cart.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "dependencies": {
    "react": "^18.3.1",
    "react-dom": "^18.3.1"
  },
  "devDependencies": {
    "vite": "^5.4.0",
    "typescript": "^5.5.0"
  }
}`}, []int{5}, `
#!/usr/bin/env node
type Item = { amount: string };
export function cartTotal(items: Item[]) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"w_f14_type_only_import_equals_require_newline", "src/lib/cart.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "dependencies": {
    "react": "^18.3.1",
    "react-dom": "^18.3.1"
  },
  "devDependencies": {
    "vite": "^5.4.0",
    "typescript": "^5.5.0"
  }
}`}, []int{5}, `import type pg =
  require('pg');
type Item = { amount: string };
export function cartTotal(items: Item[]) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"w_f15_typeof_import_in_generic", "src/lib/cart.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "dependencies": {
    "react": "^18.3.1",
    "react-dom": "^18.3.1"
  },
  "devDependencies": {
    "vite": "^5.4.0",
    "typescript": "^5.5.0"
  }
}`}, []int{5}, `export type Fs = Awaited<typeof import('node:fs')>;
export type Router = ReturnType<typeof import('express')['Router']>;
type Item = { amount: string };
export function cartTotal(items: Item[]) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"w_f16_dynamic_import_node_in_vite", "src/lib/cart.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "dependencies": {
    "react": "^18.3.1",
    "react-dom": "^18.3.1"
  },
  "devDependencies": {
    "vite": "^5.4.0",
    "typescript": "^5.5.0"
  }
}`}, []int{5}, `export const loadFs = () => import('node:fs');
export const loadPg = async () => (await import('pg')).default;
type Item = { amount: string };
export function cartTotal(items: Item[]) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"w_f17_pages_api_vite_spa_folder", "src/pages/api/cart.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "dependencies": {
    "react": "^18.3.1",
    "react-dom": "^18.3.1"
  },
  "devDependencies": {
    "vite": "^5.4.0",
    "typescript": "^5.5.0"
  }
}`}, []int{3}, `type Item = { amount: string };
export function cartTotal(items: Item[]) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"w_f18_app_route_in_cra", "src/app/cart/route.js", nil, map[string]string{"": `{
  "private": true,
  "dependencies": {
    "react": "^18.3.1",
    "react-dom": "^18.3.1",
    "react-scripts": "5.0.1"
  }
}`}, []int{2}, `export function cartTotal(items) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"w_f19_route_ts_next_in_peer_only", "app/api/route.ts", nil, map[string]string{"": `{
  "private": true,
  "peerDependencies": {
    "next": ">=14"
  }
}`}, []int{4}, `type Lot = { price: number; count: number };
const lots: Lot[] = [];
const fee = 0.05;
const revenue = lots.reduce((s, lot) => s + lot.price * lot.count * (1 - fee), 0);
`},
		{"w_f20_route_like_names app/api/cart/myroute.ts", "app/api/cart/myroute.ts", []string{""}, nil, []int{4}, `type Lot = { price: number; count: number };
const lots: Lot[] = [];
const fee = 0.05;
const revenue = lots.reduce((s, lot) => s + lot.price * lot.count * (1 - fee), 0);
`},
		{"w_f20_route_like_names app/api/cart/route.test-data.ts", "app/api/cart/route.test-data.ts", []string{""}, nil, []int{4}, `type Lot = { price: number; count: number };
const lots: Lot[] = [];
const fee = 0.05;
const revenue = lots.reduce((s, lot) => s + lot.price * lot.count * (1 - fee), 0);
`},
		{"w_f20_route_like_names app/api/cart/routes.ts", "app/api/cart/routes.ts", []string{""}, nil, []int{4}, `type Lot = { price: number; count: number };
const lots: Lot[] = [];
const fee = 0.05;
const revenue = lots.reduce((s, lot) => s + lot.price * lot.count * (1 - fee), 0);
`},
		{"w_f21_route_named_in_lib_next", "lib/app/route.ts", []string{""}, nil, []int{4}, `type Lot = { price: number; count: number };
const lots: Lot[] = [];
const fee = 0.05;
const revenue = lots.reduce((s, lot) => s + lot.price * lot.count * (1 - fee), 0);
`},
		{"w_f22_pages_api_dir_in_component_folder", "components/pages/api/cart.ts", []string{""}, nil, []int{4}, `type Lot = { price: number; count: number };
const lots: Lot[] = [];
const fee = 0.05;
const revenue = lots.reduce((s, lot) => s + lot.price * lot.count * (1 - fee), 0);
`},
		{"w_f23_markdown_fence_regex_then_snippet", "src/chat/markdown.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "dependencies": {
    "react": "^18.3.1",
    "react-dom": "^18.3.1"
  },
  "devDependencies": {
    "vite": "^5.4.0",
    "typescript": "^5.5.0"
  }
}`}, []int{3}, "type Item = { amount: string };\nexport function cartTotal(items: Item[]) {\n  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);\n  return total;\n}\nexport const isFence = (line: string) => /^```/.test(line);\nexport const nodeSample = `import { readFile } from 'node:fs/promises';`;\n"},
		{"w_f24_if_paren_regex_backtick_then_snippet", "src/lib/docs.js", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "dependencies": {
    "react": "^18.3.1",
    "react-dom": "^18.3.1"
  },
  "devDependencies": {
    "vite": "^5.4.0",
    "typescript": "^5.5.0"
  }
}`}, []int{2}, "export function cartTotal(items) {\n  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);\n  return total;\n}\nexport function tickCount(s) {\n  let n = 0;\n  for (const c of s) if (c) /`/.test(c) && n++;\n  return n;\n}\nexport const sample = `const pg = require('pg');`;\n"},
		{"w_f25_import_type_star_no_space", "src/lib/cart.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "dependencies": {
    "react": "^18.3.1",
    "react-dom": "^18.3.1"
  },
  "devDependencies": {
    "vite": "^5.4.0",
    "typescript": "^5.5.0"
  }
}`}, []int{4}, `import type*as pg from 'pg';
type Item = { amount: string };
export function cartTotal(items: Item[]) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"w_j01_js_express_jsx_member_closing", "server/ssr.js", nil, map[string]string{"": `{
  "private": true
}`}, []int{4}, `const express = require('express');
const lots = [];
const fee = 0.05;
const revenue = lots.reduce((s, lot) => s + lot.price * lot.count * (1 - fee), 0);
const html = <ui.Box>{revenue}</ui.Box>;
`},
		{"w_j02_ts_shebang_html_string", "tools/sum.ts", nil, map[string]string{"": `{
  "private": true
}`}, []int{6}, `#!/usr/bin/env node
const br = '<br/>';
type Lot = { price: number; count: number };
const lots: Lot[] = [];
const fee = 0.05;
const revenue = lots.reduce((s, lot) => s + lot.price * lot.count * (1 - fee), 0);
`},
		{"w_s01_import_clause_line_comments", "tools/sum.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module"
}`}, nil, `import {
  readFileSync, // read lots
  writeFileSync, // write report
} from 'node:fs';
type Lot = { price: number; count: number };
const lots: Lot[] = [];
const fee = 0.05;
const revenue = lots.reduce((s, lot) => s + lot.price * lot.count * (1 - fee), 0);
`},
		{"w_s02_import_defer_namespace", "tools/sum.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module"
}`}, nil, `import defer * as fs from 'node:fs';
type Lot = { price: number; count: number };
const lots: Lot[] = [];
const fee = 0.05;
const revenue = lots.reduce((s, lot) => s + lot.price * lot.count * (1 - fee), 0);
`},
		{"w_s03_type_assertion_require", "tools/sum.ts", nil, map[string]string{"": `{
  "private": true
}`}, []int{5}, `const fs = <typeof import('node:fs')>require('node:fs');
type Lot = { price: number; count: number };
const lots: Lot[] = [];
const fee = 0.05;
const revenue = lots.reduce((s, lot) => s + lot.price * lot.count * (1 - fee), 0);
`},
		{"w_s04_require_in_ternary_after_paren", "server/db.js", nil, map[string]string{"": `{
  "private": true
}`}, []int{4}, `const db = (process.env.PG ? require('pg') : null);
const lots = [];
const fee = 0.05;
const revenue = lots.reduce((s, lot) => s + lot.price * lot.count * (1 - fee), 0);
`},
		{"w_s05_use_server_bom_block_comment", "app/actions.ts", []string{""}, nil, nil, "\ufeff/**\n * Server actions of the cart.\n */\n\"use server\"\ntype Item = { amount: string };\nexport function cartTotal(items: Item[]) {\n  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);\n  return total;\n}\n"},
		{"w_s06_use_server_after_use_strict_comment", "app/actions.js", []string{""}, nil, nil, `'use strict'; // legacy
// cart actions
'use server';
export function cartTotal(items) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"w_s07_koa_import_typed_and_value", "server/app.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module"
}`}, nil, `import Koa, { type Context } from 'koa';
type Lot = { price: number; count: number };
const lots: Lot[] = [];
const fee = 0.05;
const revenue = lots.reduce((s, lot) => s + lot.price * lot.count * (1 - fee), 0);
`},
		{"w_s08_fastify_namespace_after_type_import", "server/app.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module"
}`}, nil, `import type { FastifyInstance } from 'fastify';
import * as fastify from 'fastify';
type Lot = { price: number; count: number };
const lots: Lot[] = [];
const fee = 0.05;
const revenue = lots.reduce((s, lot) => s + lot.price * lot.count * (1 - fee), 0);
`},
		{"w_s09_better_sqlite3_import_equals", "server/db.ts", nil, map[string]string{"": `{
  "private": true
}`}, nil, `import Database = require('better-sqlite3');
type Lot = { price: number; count: number };
const lots: Lot[] = [];
const fee = 0.05;
const revenue = lots.reduce((s, lot) => s + lot.price * lot.count * (1 - fee), 0);
`},
		{"w_s10_next_headers_side_effect_and_named", "lib/price.ts", []string{""}, nil, nil, `import { cookies, headers } from 'next/headers';
type Item = { amount: string };
export function cartTotal(items: Item[]) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"w_s11_server_only_cjs_require", "lib/price.js", []string{""}, nil, nil, `require('server-only');
export function cartTotal(items) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"w_s12_mysql2_require_template", "server/db.js", nil, map[string]string{"": `{
  "private": true
}`}, nil, "const mysql = require(`mysql2`);\nconst lots = [];\nconst fee = 0.05;\nconst revenue = lots.reduce((s, lot) => s + lot.price * lot.count * (1 - fee), 0);\n"},
		{"w_s13_node_import_after_arrow_regex_slash", "tools/sum.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module"
}`}, []int{6}, `const isPath = (s: string) => /\//.test(s);
import { readFileSync } from 'node:fs';
type Lot = { price: number; count: number };
const lots: Lot[] = [];
const fee = 0.05;
const revenue = lots.reduce((s, lot) => s + lot.price * lot.count * (1 - fee), 0);
`},
		{"w_s14_pages_api_catchall_js", "pages/api/[...slug].js", []string{""}, nil, nil, `const lots = [];
const fee = 0.05;
const revenue = lots.reduce((s, lot) => s + lot.price * lot.count * (1 - fee), 0);
`},
		{"w_s15_app_route_parallel_intercept", "src/app/@modal/(.)cart/route.ts", []string{""}, nil, nil, `type Lot = { price: number; count: number };
const lots: Lot[] = [];
const fee = 0.05;
const revenue = lots.reduce((s, lot) => s + lot.price * lot.count * (1 - fee), 0);
`},
		{"w_s16_nested_monorepo_src_app_route", "packages/shop/web/src/app/api/cart/route.ts", []string{"packages/shop/web"}, map[string]string{"": `{"private": true, "workspaces": ["packages/*/*"]}`}, nil, `type Lot = { price: number; count: number };
const lots: Lot[] = [];
const fee = 0.05;
const revenue = lots.reduce((s, lot) => s + lot.price * lot.count * (1 - fee), 0);
`},
		{"w_s17_shebang_then_bom_less_crlf_js", "tools/sum.js", nil, map[string]string{"": `{
  "private": true
}`}, nil, "#!/usr/bin/env node\r\n'use strict';\r\nconst lots = [];\r\nconst fee = 0.05;\r\nconst revenue = lots.reduce((s, lot) => s + lot.price * lot.count * (1 - fee), 0);\r\n"},
		{"w_s18_express_import_in_ts_namespace_free", "server/app.mts", nil, map[string]string{"": `{
  "private": true,
  "type": "module"
}`}, nil, `import express, { type Request } from 'express';
type Lot = { price: number; count: number };
const lots: Lot[] = [];
const fee = 0.05;
const revenue = lots.reduce((s, lot) => s + lot.price * lot.count * (1 - fee), 0);
`},
		{"w_s19_unicode_named_import", "tools/sum.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module"
}`}, []int{5}, `import { readFileSync as ανάγνωση } from 'node:fs';
type Lot = { price: number; count: number };
const lots: Lot[] = [];
const fee = 0.05;
const revenue = lots.reduce((s, lot) => s + lot.price * lot.count * (1 - fee), 0);
`},
		{"w_s20_paren_require_call", "tools/sum.js", nil, map[string]string{"": `{
  "private": true
}`}, []int{4}, `const fs = (require)('node:fs');
const lots = [];
const fee = 0.05;
const revenue = lots.reduce((s, lot) => s + lot.price * lot.count * (1 - fee), 0);
`},
		{"w_s21_require_after_arrow_regex_backtick", "tools/sum.js", nil, map[string]string{"": `{
  "private": true
}`}, []int{5}, "const hasTick = (s) => /`/.test(s);\nconst fs = require('node:fs');\nconst lots = [];\nconst fee = 0.05;\nconst revenue = lots.reduce((s, lot) => s + lot.price * lot.count * (1 - fee), 0);\n"},
		{"z_b01_type_only_multiline_forms", "src/lib/cart.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "dependencies": {
    "react": "^18.3.1",
    "react-dom": "^18.3.1"
  },
  "devDependencies": {
    "vite": "^5.4.0",
    "typescript": "^5.5.0"
  }
}`}, []int{11}, `import type {
  Request,
} from 'express';
import {
  type Response,
  type NextFunction,
} from 'express';
import type * as P from 'pg';
type Item = { amount: string };
export function cartTotal(items: Item[]) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"z_b02_type_tab_specifier", "src/lib/cart.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "dependencies": {
    "react": "^18.3.1",
    "react-dom": "^18.3.1"
  },
  "devDependencies": {
    "vite": "^5.4.0",
    "typescript": "^5.5.0"
  }
}`}, []int{4}, `import {type	Request} from 'express';
type Item = { amount: string };
export function cartTotal(items: Item[]) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"z_b03_type_newline_specifier", "src/lib/cart.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "dependencies": {
    "react": "^18.3.1",
    "react-dom": "^18.3.1"
  },
  "devDependencies": {
    "vite": "^5.4.0",
    "typescript": "^5.5.0"
  }
}`}, []int{7}, `import {
  type
  Request,
} from 'express';
type Item = { amount: string };
export function cartTotal(items: Item[]) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"z_b04_type_comment_specifier", "src/lib/cart.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "dependencies": {
    "react": "^18.3.1",
    "react-dom": "^18.3.1"
  },
  "devDependencies": {
    "vite": "^5.4.0",
    "typescript": "^5.5.0"
  }
}`}, []int{4}, `import { type /* req */ Request } from 'express';
type Item = { amount: string };
export function cartTotal(items: Item[]) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"z_b05_jsdoc_header_mentions_node", "src/lib/cart.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "dependencies": {
    "react": "^18.3.1",
    "react-dom": "^18.3.1"
  },
  "devDependencies": {
    "vite": "^5.4.0",
    "typescript": "^5.5.0"
  }
}`}, []int{8}, `/**
 * Not for node: import fs from 'node:fs';
 * const pg = require('pg');
 */
import { z } from 'zod';
type Item = { amount: string };
export function cartTotal(items: Item[]) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"z_b06_trailing_comment_mentions", "src/lib/cart.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "dependencies": {
    "react": "^18.3.1",
    "react-dom": "^18.3.1"
  },
  "devDependencies": {
    "vite": "^5.4.0",
    "typescript": "^5.5.0"
  }
}`}, []int{5}, `import { z } from 'zod'; // import fs from 'node:fs'
import { y } from './y'; /* require('express') */
type Item = { amount: string };
export function cartTotal(items: Item[]) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"z_b07_attr_value_mentions", "src/lib/cart.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "dependencies": {
    "react": "^18.3.1",
    "react-dom": "^18.3.1"
  },
  "devDependencies": {
    "vite": "^5.4.0",
    "typescript": "^5.5.0"
  }
}`}, []int{4}, `import cfg from './cfg.json' with { type: 'json', note: "import 'node:fs'" };
type Item = { amount: string };
export function cartTotal(items: Item[]) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"z_b08_require_arg_snippet", "src/lib/cart.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "dependencies": {
    "react": "^18.3.1",
    "react-dom": "^18.3.1"
  },
  "devDependencies": {
    "vite": "^5.4.0",
    "typescript": "^5.5.0"
  }
}`}, []int{5}, `const docs = require('./docs')("import fs from 'node:fs'");
const fs = require('node:fs');
type Item = { amount: string };
export function cartTotal(items: Item[]) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"z_b09_lookalike_packages", "src/lib/cart.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "dependencies": {
    "react": "^18.3.1",
    "react-dom": "^18.3.1"
  },
  "devDependencies": {
    "vite": "^5.4.0",
    "typescript": "^5.5.0"
  }
}`}, []int{9}, `import pgBrowser from 'pg-browser';
import compose from 'koa-compose';
import { body } from 'express-validator';
import fetch from 'node-fetch';
import x from './node:fs';
import s from 'next/server-actions-shim';
type Item = { amount: string };
export function cartTotal(items: Item[]) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"z_b10_template_first", "src/lib/cart.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "dependencies": {
    "react": "^18.3.1",
    "react-dom": "^18.3.1"
  },
  "devDependencies": {
    "vite": "^5.4.0",
    "typescript": "^5.5.0"
  }
}`}, []int{6}, "`\nimport fs from 'node:fs';\n`;\ntype Item = { amount: string };\nexport function cartTotal(items: Item[]) {\n  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);\n  return total;\n}\n"},
		{"z_b11_regex_first", "src/lib/cart.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "dependencies": {
    "react": "^18.3.1",
    "react-dom": "^18.3.1"
  },
  "devDependencies": {
    "vite": "^5.4.0",
    "typescript": "^5.5.0"
  }
}`}, []int{4}, `/import fs from 'node:fs'/.test(location.href);
type Item = { amount: string };
export function cartTotal(items: Item[]) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"z_b12_string_continuation", "src/lib/cart.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "dependencies": {
    "react": "^18.3.1",
    "react-dom": "^18.3.1"
  },
  "devDependencies": {
    "vite": "^5.4.0",
    "typescript": "^5.5.0"
  }
}`}, []int{5}, `import a from './a\
import fs from "node:fs"';
type Item = { amount: string };
export function cartTotal(items: Item[]) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"z_b13_comment_slash_star_slash", "src/lib/cart.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "dependencies": {
    "react": "^18.3.1",
    "react-dom": "^18.3.1"
  },
  "devDependencies": {
    "vite": "^5.4.0",
    "typescript": "^5.5.0"
  }
}`}, []int{5}, `/*/ import fs from 'node:fs'; /*/
import { z } from 'zod';
type Item = { amount: string };
export function cartTotal(items: Item[]) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"z_b14_html_comment_annexb", "src/lib/cart.js", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "dependencies": {
    "react": "^18.3.1",
    "react-dom": "^18.3.1"
  },
  "devDependencies": {
    "vite": "^5.4.0",
    "typescript": "^5.5.0"
  }
}`}, []int{3}, `<!-- import fs from 'node:fs' -->
export function cartTotal(items) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"z_b15_header_then_snippet_template", "src/lib/cart.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "dependencies": {
    "react": "^18.3.1",
    "react-dom": "^18.3.1"
  },
  "devDependencies": {
    "vite": "^5.4.0",
    "typescript": "^5.5.0"
  }
}`}, []int{7}, "import { z } from 'zod';\nexport const snippet = `\nimport fs from 'node:fs';\n`;\ntype Item = { amount: string };\nexport function cartTotal(items: Item[]) {\n  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);\n  return total;\n}\n"},
		{"z_b16_use_server_expression", "lib/cart.ts", []string{""}, nil, []int{4}, `'use server' + location.hash;
type Item = { amount: string };
export function cartTotal(items: Item[]) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"z_b17_use_server_member", "lib/cart.ts", []string{""}, nil, []int{4}, `'use server'.split(' ').forEach(console.log);
type Item = { amount: string };
export function cartTotal(items: Item[]) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"z_b18_use_client_then_server_word", "lib/cart.ts", []string{""}, nil, []int{5}, `'use client';
import { z } from 'zod';
type Item = { amount: string };
export function cartTotal(items: Item[]) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"z_b19_import_named_from_string_like_server", "src/lib/cart.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "dependencies": {
    "react": "^18.3.1",
    "react-dom": "^18.3.1"
  },
  "devDependencies": {
    "vite": "^5.4.0",
    "typescript": "^5.5.0"
  }
}`}, []int{5}, `import { serverOnly } from './server-only';
import { headers } from './next/headers';
type Item = { amount: string };
export function cartTotal(items: Item[]) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"z_b20_scoped_pg", "src/lib/cart.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "dependencies": {
    "react": "^18.3.1",
    "react-dom": "^18.3.1"
  },
  "devDependencies": {
    "vite": "^5.4.0",
    "typescript": "^5.5.0"
  }
}`}, []int{5}, `import pg from '@electric-sql/pg';
import ex from '@types/express';
type Item = { amount: string };
export function cartTotal(items: Item[]) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"z_b21_empty_braces_express", "src/lib/cart.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "dependencies": {
    "react": "^18.3.1",
    "react-dom": "^18.3.1"
  },
  "devDependencies": {
    "vite": "^5.4.0",
    "typescript": "^5.5.0"
  }
}`}, []int{4}, `import {} from 'express';
type Item = { amount: string };
export function cartTotal(items: Item[]) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"z_b22_type_default_named_typeX", "src/lib/cart.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "dependencies": {
    "react": "^18.3.1",
    "react-dom": "^18.3.1"
  },
  "devDependencies": {
    "vite": "^5.4.0",
    "typescript": "^5.5.0"
  }
}`}, []int{5}, `import typeX from './t';
import { z } from 'zod';
type Item = { amount: string };
export function cartTotal(items: Item[]) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"z_b23_arrow_regex_division_before_header", "src/lib/cart.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "dependencies": {
    "react": "^18.3.1",
    "react-dom": "^18.3.1"
  },
  "devDependencies": {
    "vite": "^5.4.0",
    "typescript": "^5.5.0"
  }
}`}, []int{5}, `/* a => /x/ */
import { z } from 'zod';
type Item = { amount: string };
export function cartTotal(items: Item[]) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"z_b24_require_member_dot_require", "src/lib/cart.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "dependencies": {
    "react": "^18.3.1",
    "react-dom": "^18.3.1"
  },
  "devDependencies": {
    "vite": "^5.4.0",
    "typescript": "^5.5.0"
  }
}`}, []int{5}, `const r = mod.require;
const pg = r('pg');
type Item = { amount: string };
export function cartTotal(items: Item[]) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"z_b25_masked_hole_template_require", "src/lib/cart.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "dependencies": {
    "react": "^18.3.1",
    "react-dom": "^18.3.1"
  },
  "devDependencies": {
    "vite": "^5.4.0",
    "typescript": "^5.5.0"
  }
}`}, []int{4}, "const x = require(`${'node:fs'}`);\ntype Item = { amount: string };\nexport function cartTotal(items: Item[]) {\n  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);\n  return total;\n}\n"},
		{"z_b26_template_hole_specifier", "src/lib/cart.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "dependencies": {
    "react": "^18.3.1",
    "react-dom": "^18.3.1"
  },
  "devDependencies": {
    "vite": "^5.4.0",
    "typescript": "^5.5.0"
  }
}`}, []int{5}, "const m = require(`./locale/${lang}`);\nconst fs = require('node:fs');\ntype Item = { amount: string };\nexport function cartTotal(items: Item[]) {\n  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);\n  return total;\n}\n"},
		{"z_c01_require_called", "tools/sum.js", nil, map[string]string{"": `{
  "private": true
}`}, []int{5}, `const debug = require('debug')('app');
const fs = require('node:fs');
const lots = [];
const fee = 0.05;
const revenue = lots.reduce((s, lot) => s + lot.price * lot.count * (1 - fee), 0);
`},
		{"z_c02_require_expression_arg", "tools/sum.js", nil, map[string]string{"": `{
  "private": true
}`}, []int{5}, `const p = require('./' + name);
const fs = require('node:fs');
const lots = [];
const fee = 0.05;
const revenue = lots.reduce((s, lot) => s + lot.price * lot.count * (1 - fee), 0);
`},
		{"z_c03_type_alias_between", "tools/sum.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module"
}`}, []int{7}, `import a from './a';
type T = number;
import fs from 'node:fs';
type Lot = { price: number; count: number };
const lots: Lot[] = [];
const fee = 0.05;
const revenue = lots.reduce((s, lot) => s + lot.price * lot.count * (1 - fee), 0);
`},
		{"z_c04_declare_between", "tools/sum.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module"
}`}, []int{7}, `import a from './a';
declare const VERSION: string;
import fs from 'node:fs';
type Lot = { price: number; count: number };
const lots: Lot[] = [];
const fee = 0.05;
const revenue = lots.reduce((s, lot) => s + lot.price * lot.count * (1 - fee), 0);
`},
		{"z_c05_interface_between", "tools/sum.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module"
}`}, []int{7}, `import a from './a';
interface P { x: number }
import fs from 'node:fs';
type Lot = { price: number; count: number };
const lots: Lot[] = [];
const fee = 0.05;
const revenue = lots.reduce((s, lot) => s + lot.price * lot.count * (1 - fee), 0);
`},
		{"z_c06_export_default_between", "tools/sum.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module"
}`}, []int{6}, `export default 1;
import fs from 'node:fs';
type Lot = { price: number; count: number };
const lots: Lot[] = [];
const fee = 0.05;
const revenue = lots.reduce((s, lot) => s + lot.price * lot.count * (1 - fee), 0);
`},
		{"z_c07_export_empty_between", "tools/sum.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module"
}`}, []int{6}, `export {};
import fs from 'node:fs';
type Lot = { price: number; count: number };
const lots: Lot[] = [];
const fee = 0.05;
const revenue = lots.reduce((s, lot) => s + lot.price * lot.count * (1 - fee), 0);
`},
		{"z_c08_export_const_require", "tools/sum.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module"
}`}, []int{5}, `export const fs = require('node:fs');
type Lot = { price: number; count: number };
const lots: Lot[] = [];
const fee = 0.05;
const revenue = lots.reduce((s, lot) => s + lot.price * lot.count * (1 - fee), 0);
`},
		{"z_c09_directive_after_import", "tools/sum.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module"
}`}, []int{7}, `import a from './a';
'use client';
import fs from 'node:fs';
type Lot = { price: number; count: number };
const lots: Lot[] = [];
const fee = 0.05;
const revenue = lots.reduce((s, lot) => s + lot.price * lot.count * (1 - fee), 0);
`},
		{"z_c10_nested_destructure", "tools/sum.js", nil, map[string]string{"": `{
  "private": true
}`}, []int{5}, `const { a: { b } } = require('./x');
const fs = require('node:fs');
const lots = [];
const fee = 0.05;
const revenue = lots.reduce((s, lot) => s + lot.price * lot.count * (1 - fee), 0);
`},
		{"z_c11_mixed_declarators", "tools/sum.js", nil, map[string]string{"": `{
  "private": true
}`}, []int{4}, `const fs = require('node:fs'), x = 1;
const lots = [];
const fee = 0.05;
const revenue = lots.reduce((s, lot) => s + lot.price * lot.count * (1 - fee), 0);
`},
		{"z_c12_string_named_import", "tools/sum.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module"
}`}, []int{6}, `import { "a-b" as ab } from './x';
import fs from 'node:fs';
type Lot = { price: number; count: number };
const lots: Lot[] = [];
const fee = 0.05;
const revenue = lots.reduce((s, lot) => s + lot.price * lot.count * (1 - fee), 0);
`},
		{"z_c13_two_statements_one_line_no_semi_comment", "tools/sum.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module"
}`}, []int{5}, `import a from './a' /* c */ import fs from 'node:fs';
type Lot = { price: number; count: number };
const lots: Lot[] = [];
const fee = 0.05;
const revenue = lots.reduce((s, lot) => s + lot.price * lot.count * (1 - fee), 0);
`},
		{"z_c14_dynamic_import_in_header", "tools/sum.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module"
}`}, []int{5}, `const m = await import('node:fs');
type Lot = { price: number; count: number };
const lots: Lot[] = [];
const fee = 0.05;
const revenue = lots.reduce((s, lot) => s + lot.price * lot.count * (1 - fee), 0);
`},
		{"z_c15_require_resolve", "tools/sum.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module"
}`}, []int{5}, `const p = require.resolve('node:fs');
type Lot = { price: number; count: number };
const lots: Lot[] = [];
const fee = 0.05;
const revenue = lots.reduce((s, lot) => s + lot.price * lot.count * (1 - fee), 0);
`},
		{"z_c16_expression_statement_then_node", "tools/sum.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module"
}`}, []int{6}, `console.log('start');
import fs from 'node:fs';
type Lot = { price: number; count: number };
const lots: Lot[] = [];
const fee = 0.05;
const revenue = lots.reduce((s, lot) => s + lot.price * lot.count * (1 - fee), 0);
`},
		{"z_c17_iife_then_require", "tools/sum.js", nil, map[string]string{"": `{
  "private": true
}`}, []int{5}, `(() => {})();
const fs = require('node:fs');
const lots = [];
const fee = 0.05;
const revenue = lots.reduce((s, lot) => s + lot.price * lot.count * (1 - fee), 0);
`},
		{"z_r01_pages_apiary", "pages/apiary/x.ts", []string{""}, nil, []int{3}, `type Item = { amount: string };
export function cartTotal(items: Item[]) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"z_r02_pages_api_ts_page", "pages/api.ts", []string{""}, nil, []int{3}, `type Item = { amount: string };
export function cartTotal(items: Item[]) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"z_r03_app_myroute", "app/shop/myroute.ts", []string{""}, nil, []int{3}, `type Item = { amount: string };
export function cartTotal(items: Item[]) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"z_r04_app_route_dts", "app/shop/route.d.ts", []string{""}, nil, []int{3}, `type Item = { amount: string };
export function cartTotal(items: Item[]) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"z_r05_app_route_mts", "app/shop/route.mts", []string{""}, nil, []int{3}, `type Item = { amount: string };
export function cartTotal(items: Item[]) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"z_r06_app_pages_api_nested", "app/pages/api/x.ts", []string{""}, nil, []int{3}, `type Item = { amount: string };
export function cartTotal(items: Item[]) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"z_r07_monorepo_root_next_pkg_ui", "packages/ui/src/app/route.ts", []string{""}, map[string]string{"packages/ui": `{"private": true, "type": "module", "dependencies": {"react": "^18.3.1", "react-dom": "^18.3.1"}, "devDependencies": {"vite": "^5.4.0", "typescript": "^5.5.0"}}`}, []int{3}, `type Item = { amount: string };
export function cartTotal(items: Item[]) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"z_r08_next_in_peer_only", "app/api/route.ts", nil, map[string]string{"": `{
  "private": true,
  "peerDependencies": {
    "next": "15"
  }
}`}, []int{3}, `type Item = { amount: string };
export function cartTotal(items: Item[]) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"z_r09_src_app_group_route", "src/app/(shop)/api/cart/route.js", []string{""}, nil, nil, `export function cartTotal(items) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"z_r10_public_app_route", "public/app/route.js", []string{""}, nil, []int{2}, `export function cartTotal(items) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"z_r11_src_pages_api_dev_dep", "src/pages/api/cart.ts", []string{""}, nil, nil, `type Item = { amount: string };
export function cartTotal(items: Item[]) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"z_r12_route_ts_in_components", "components/route.ts", []string{""}, nil, []int{3}, `type Item = { amount: string };
export function cartTotal(items: Item[]) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"z_s01_multiline_attr_with_then_node", "tools/sum.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module"
}`}, nil, `import prices from './prices.json' with {
  type: 'json'
};
import { readFileSync } from 'node:fs';
type Lot = { price: number; count: number };
const lots: Lot[] = [];
const fee = 0.05;
const revenue = lots.reduce((s, lot) => s + lot.price * lot.count * (1 - fee), 0);
`},
		{"z_s02_assert_attr_no_semi_then_node", "tools/sum.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module"
}`}, nil, `import prices from './prices.json' assert { type: 'json' }
import { readFileSync } from 'node:fs'
type Lot = { price: number; count: number };
const lots: Lot[] = [];
const fee = 0.05;
const revenue = lots.reduce((s, lot) => s + lot.price * lot.count * (1 - fee), 0);
`},
		{"z_s03_comments_inside_and_between", "tools/sum.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module"
}`}, nil, `import a /* first */ from './a'; // trailing
/* block
   spanning */
import { /* x */ readFileSync /* y */ } /* z */ from /* w */ 'node:fs' /* v */;
type Lot = { price: number; count: number };
const lots: Lot[] = [];
const fee = 0.05;
const revenue = lots.reduce((s, lot) => s + lot.price * lot.count * (1 - fee), 0);
`},
		{"z_s04_asi_imports_then_require", "tools/sum.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module"
}`}, nil, `import a from './a'
import b from './b'
const fs = require('node:fs')
type Lot = { price: number; count: number };
const lots: Lot[] = [];
const fee = 0.05;
const revenue = lots.reduce((s, lot) => s + lot.price * lot.count * (1 - fee), 0);
`},
		{"z_s05_two_declarators", "tools/sum.js", nil, map[string]string{"": `{
  "private": true
}`}, nil, `const a = require('./a'), fs = require('node:fs');
const lots = [];
const fee = 0.05;
const revenue = lots.reduce((s, lot) => s + lot.price * lot.count * (1 - fee), 0);
`},
		{"z_s06_destructure_rename", "tools/sum.js", nil, map[string]string{"": `{
  "private": true
}`}, nil, `const { readFileSync: read, writeFileSync } = require('node:fs');
const lots = [];
const fee = 0.05;
const revenue = lots.reduce((s, lot) => s + lot.price * lot.count * (1 - fee), 0);
`},
		{"z_s07_array_then_object_destructure", "tools/sum.js", nil, map[string]string{"": `{
  "private": true
}`}, nil, `const [first] = require('./list'), { join } = require('node:path');
const lots = [];
const fee = 0.05;
const revenue = lots.reduce((s, lot) => s + lot.price * lot.count * (1 - fee), 0);
`},
		{"z_s08_member_chain_then_node", "tools/sum.js", nil, map[string]string{"": `{
  "private": true
}`}, nil, `const x = require('./a')['default'].b;
const fsp = require('node:fs').promises;
const lots = [];
const fee = 0.05;
const revenue = lots.reduce((s, lot) => s + lot.price * lot.count * (1 - fee), 0);
`},
		{"z_s09_bare_requires", "tools/sum.js", nil, map[string]string{"": `{
  "private": true
}`}, nil, `require('./polyfill');
require('node:process');
const lots = [];
const fee = 0.05;
const revenue = lots.reduce((s, lot) => s + lot.price * lot.count * (1 - fee), 0);
`},
		{"z_s10_import_equals_chain", "tools/sum.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module"
}`}, nil, `import a = require('./a');
export import fs = require('node:fs');
type Lot = { price: number; count: number };
const lots: Lot[] = [];
const fee = 0.05;
const revenue = lots.reduce((s, lot) => s + lot.price * lot.count * (1 - fee), 0);
`},
		{"z_s11_reexports_then_node", "tools/sum.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module"
}`}, nil, `export { default } from './x';
export { a as b, c, } from './y';
export type * from './t';
import fs from 'node:fs';
type Lot = { price: number; count: number };
const lots: Lot[] = [];
const fee = 0.05;
const revenue = lots.reduce((s, lot) => s + lot.price * lot.count * (1 - fee), 0);
`},
		{"z_s12_let_var_and_empty_statements", "tools/sum.js", nil, map[string]string{"": `{
  "private": true
}`}, nil, `;;
let a = require('./a');;
var fs = require('node:fs')
const lots = [];
const fee = 0.05;
const revenue = lots.reduce((s, lot) => s + lot.price * lot.count * (1 - fee), 0);
`},
		{"z_s13_multiline_require", "tools/sum.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module"
}`}, nil, `const fs = require(
  'node:fs'
);
type Lot = { price: number; count: number };
const lots: Lot[] = [];
const fee = 0.05;
const revenue = lots.reduce((s, lot) => s + lot.price * lot.count * (1 - fee), 0);
`},
		{"z_s14_default_and_namespace", "tools/sum.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module"
}`}, nil, `import def, * as ns from 'node:fs';
type Lot = { price: number; count: number };
const lots: Lot[] = [];
const fee = 0.05;
const revenue = lots.reduce((s, lot) => s + lot.price * lot.count * (1 - fee), 0);
`},
		{"z_s15_side_effect_imports", "tools/sum.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module"
}`}, nil, `import './a.css';
import 'node:process';
type Lot = { price: number; count: number };
const lots: Lot[] = [];
const fee = 0.05;
const revenue = lots.reduce((s, lot) => s + lot.price * lot.count * (1 - fee), 0);
`},
		{"z_s16_crlf_header", "tools/sum.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module"
}`}, nil, "import a from './a';\r\nimport fs from 'node:fs'\r\ntype Lot = { price: number; count: number };\nconst lots: Lot[] = [];\nconst fee = 0.05;\nconst revenue = lots.reduce((s, lot) => s + lot.price * lot.count * (1 - fee), 0);\n"},
		{"z_s17_type_and_value_mixed_braces", "tools/sum.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module"
}`}, nil, `import {
  type Stats,
  readFileSync,
} from 'node:fs';
type Lot = { price: number; count: number };
const lots: Lot[] = [];
const fee = 0.05;
const revenue = lots.reduce((s, lot) => s + lot.price * lot.count * (1 - fee), 0);
`},
		{"z_s18_named_type_value", "tools/sum.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module"
}`}, nil, `import { type } from 'node:util';
type Lot = { price: number; count: number };
const lots: Lot[] = [];
const fee = 0.05;
const revenue = lots.reduce((s, lot) => s + lot.price * lot.count * (1 - fee), 0);
`},
		{"z_s19_import_type_as_alias_value", "tools/sum.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module"
}`}, nil, `import { type as kind } from 'node:util';
type Lot = { price: number; count: number };
const lots: Lot[] = [];
const fee = 0.05;
const revenue = lots.reduce((s, lot) => s + lot.price * lot.count * (1 - fee), 0);
`},
		{"z_s20_require_comment_spans_line", "tools/sum.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module"
}`}, nil, `const fs = require('node:fs') /* the fs
   module */
type Lot = { price: number; count: number };
const lots: Lot[] = [];
const fee = 0.05;
const revenue = lots.reduce((s, lot) => s + lot.price * lot.count * (1 - fee), 0);
`},
		{"z_s21_cdn_url_and_glob_specifier", "tools/sum.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module"
}`}, nil, `import x from 'https://cdn.example/x.js';
import g from './a/*';
import fs from 'node:fs';
type Lot = { price: number; count: number };
const lots: Lot[] = [];
const fee = 0.05;
const revenue = lots.reduce((s, lot) => s + lot.price * lot.count * (1 - fee), 0);
`},
		{"z_s22_attr_strings_with_braces", "tools/sum.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module"
}`}, nil, `import a from './a.json' with { type: '}', x: '{' };
import fs from 'node:fs';
type Lot = { price: number; count: number };
const lots: Lot[] = [];
const fee = 0.05;
const revenue = lots.reduce((s, lot) => s + lot.price * lot.count * (1 - fee), 0);
`},
		{"z_s23_quoted_attr_key", "tools/sum.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module"
}`}, nil, `import a from './a.json' with { "type": "json" };
import fs from 'node:fs';
type Lot = { price: number; count: number };
const lots: Lot[] = [];
const fee = 0.05;
const revenue = lots.reduce((s, lot) => s + lot.price * lot.count * (1 - fee), 0);
`},
		{"z_s24_after_directive_prologue_and_comment", "tools/sum.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module"
}`}, nil, "\ufeff// tool\n'use strict';\n/** doc */\nimport fs from 'node:fs';\ntype Lot = { price: number; count: number };\nconst lots: Lot[] = [];\nconst fee = 0.05;\nconst revenue = lots.reduce((s, lot) => s + lot.price * lot.count * (1 - fee), 0);\n"},
		{"z_s25_comment_only_block_glued", "tools/sum.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module"
}`}, nil, `/**/import fs from 'node:fs';
type Lot = { price: number; count: number };
const lots: Lot[] = [];
const fee = 0.05;
const revenue = lots.reduce((s, lot) => s + lot.price * lot.count * (1 - fee), 0);
`},
		{"z_s26_express_after_many_type_imports", "tools/sum.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module"
}`}, nil, `import type { A } from './a';
import type * as B from './b';
import { type C } from './c';
import express from 'express';
type Lot = { price: number; count: number };
const lots: Lot[] = [];
const fee = 0.05;
const revenue = lots.reduce((s, lot) => s + lot.price * lot.count * (1 - fee), 0);
`},
		{"z_s27_next_server_subpath_root_pg", "tools/sum.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module"
}`}, nil, `import { Pool } from 'pg/lib/index.js';
type Lot = { price: number; count: number };
const lots: Lot[] = [];
const fee = 0.05;
const revenue = lots.reduce((s, lot) => s + lot.price * lot.count * (1 - fee), 0);
`},
		{"z_s28_require_template_member", "tools/sum.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module"
}`}, nil, "const { readFileSync } = require(`node:fs`);\ntype Lot = { price: number; count: number };\nconst lots: Lot[] = [];\nconst fee = 0.05;\nconst revenue = lots.reduce((s, lot) => s + lot.price * lot.count * (1 - fee), 0);\n"},
		{"z_s29_tabs_and_semicolon_space", "tools/sum.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module"
}`}, nil, `import	a	from	'./a'	;
import	fs	from	'node:fs' ;
type Lot = { price: number; count: number };
const lots: Lot[] = [];
const fee = 0.05;
const revenue = lots.reduce((s, lot) => s + lot.price * lot.count * (1 - fee), 0);
`},
		{"z_s30_server_only_after_reexport_star_as", "lib/price.ts", []string{""}, nil, nil, `export * as money from './money';
import 'server-only';
type Lot = { price: number; count: number };
const lots: Lot[] = [];
const fee = 0.05;
const revenue = lots.reduce((s, lot) => s + lot.price * lot.count * (1 - fee), 0);
`},
		{"z_x01_bom_then_shebang", "tools/sum.js", nil, map[string]string{"": `{
  "private": true
}`}, []int{4}, "\ufeff#!/usr/bin/env node\nconst lots = [];\nconst fee = 0.05;\nconst revenue = lots.reduce((s, lot) => s + lot.price * lot.count * (1 - fee), 0);\n"},
		{"z_x02_mjs_node_import", "tools/sum.mjs", nil, map[string]string{"": `{
  "private": true
}`}, nil, `import fs from 'node:fs';
const lots = [];
const fee = 0.05;
const revenue = lots.reduce((s, lot) => s + lot.price * lot.count * (1 - fee), 0);
`},
		{"z_x03_cts_require", "tools/sum.cts", nil, map[string]string{"": `{
  "private": true
}`}, nil, `const fs = require('node:fs');
type Lot = { price: number; count: number };
const lots: Lot[] = [];
const fee = 0.05;
const revenue = lots.reduce((s, lot) => s + lot.price * lot.count * (1 - fee), 0);
`},
		{"z_x04_node_import_with_jsx_like_comment", "tools/sum.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module"
}`}, []int{6}, `import fs from 'node:fs';
// see <a href=x/>
type Lot = { price: number; count: number };
const lots: Lot[] = [];
const fee = 0.05;
const revenue = lots.reduce((s, lot) => s + lot.price * lot.count * (1 - fee), 0);
`},
		{"y_b01_type_crlf_specifier", "src/lib/cart.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "dependencies": {
    "react": "^18.3.1",
    "react-dom": "^18.3.1"
  },
  "devDependencies": {
    "vite": "^5.4.0",
    "typescript": "^5.5.0"
  }
}`}, []int{7}, "import {\r\n  type\r\n  Request,\r\n} from 'express';\r\ntype Item = { amount: string };\nexport function cartTotal(items: Item[]) {\n  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);\n  return total;\n}\n"},
		{"y_b02_import_type_newline_brace", "src/lib/cart.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "dependencies": {
    "react": "^18.3.1",
    "react-dom": "^18.3.1"
  },
  "devDependencies": {
    "vite": "^5.4.0",
    "typescript": "^5.5.0"
  }
}`}, []int{5}, `import type
{ Request } from 'express';
type Item = { amount: string };
export function cartTotal(items: Item[]) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"y_b03_minified_type_import", "src/lib/cart.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "dependencies": {
    "react": "^18.3.1",
    "react-dom": "^18.3.1"
  },
  "devDependencies": {
    "vite": "^5.4.0",
    "typescript": "^5.5.0"
  }
}`}, []int{4}, `import type{Request}from'express';import{type Pool}from'pg';
type Item = { amount: string };
export function cartTotal(items: Item[]) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"y_b04_type_spec_after_comma_tab", "src/lib/cart.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "dependencies": {
    "react": "^18.3.1",
    "react-dom": "^18.3.1"
  },
  "devDependencies": {
    "vite": "^5.4.0",
    "typescript": "^5.5.0"
  }
}`}, []int{4}, `import { type Request,	type Response } from 'express';
type Item = { amount: string };
export function cartTotal(items: Item[]) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"y_b05_export_import_type_equals", "src/lib/cart.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "dependencies": {
    "react": "^18.3.1",
    "react-dom": "^18.3.1"
  },
  "devDependencies": {
    "vite": "^5.4.0",
    "typescript": "^5.5.0"
  }
}`}, []int{4}, `export import type P = require('pg');
type Item = { amount: string };
export function cartTotal(items: Item[]) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"y_s01_minified_value_import", "tools/sum.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module"
}`}, nil, `import{Pool}from'pg';import x from'node:fs'
type Lot = { price: number; count: number };
const lots: Lot[] = [];
const fee = 0.05;
const revenue = lots.reduce((s, lot) => s + lot.price * lot.count * (1 - fee), 0);
`},
		{"y_s02_default_plus_type", "tools/sum.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module"
}`}, nil, `import express, { type Request } from 'express';
type Lot = { price: number; count: number };
const lots: Lot[] = [];
const fee = 0.05;
const revenue = lots.reduce((s, lot) => s + lot.price * lot.count * (1 - fee), 0);
`},
		{"y_s03_type_spec_then_value_tab", "tools/sum.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module"
}`}, nil, `import { type Request,	Router } from 'express';
type Lot = { price: number; count: number };
const lots: Lot[] = [];
const fee = 0.05;
const revenue = lots.reduce((s, lot) => s + lot.price * lot.count * (1 - fee), 0);
`},
		{"q_b01_virtual_node_module", "src/lib/cart.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "dependencies": {
    "react": "^18.3.1",
    "react-dom": "^18.3.1"
  },
  "devDependencies": {
    "vite": "^5.4.0",
    "typescript": "^5.5.0"
  }
}`}, []int{5}, `import shim from 'virtual:node:fs';
import p from '/@id/node:path';
type Item = { amount: string };
export function cartTotal(items: Item[]) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"q_b02_require_bracket_string_mentions", "src/lib/cart.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "dependencies": {
    "react": "^18.3.1",
    "react-dom": "^18.3.1"
  },
  "devDependencies": {
    "vite": "^5.4.0",
    "typescript": "^5.5.0"
  }
}`}, []int{5}, "const env = require('./env')['node:fs'];\nconst t = require('./t')[`express`];\ntype Item = { amount: string };\nexport function cartTotal(items: Item[]) {\n  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);\n  return total;\n}\n"},
		{"q_b03_use_server_mismatched_quote_string", "lib/cart.ts", []string{""}, nil, []int{4}, `'use server";'
type Item = { amount: string };
export function cartTotal(items: Item[]) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"q_b04_use_server_then_strict_neq", "lib/cart.ts", []string{""}, nil, []int{5}, `'use server'
  !== window.name && console.log('x');
type Item = { amount: string };
export function cartTotal(items: Item[]) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"q_b05_use_server_then_in", "lib/cart.ts", []string{""}, nil, []int{5}, `'use server'
  in window || console.log('x');
type Item = { amount: string };
export function cartTotal(items: Item[]) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"q_b06_use_server_then_instanceof", "lib/cart.ts", []string{""}, nil, []int{5}, `'use server'
instanceof Object || console.log('x');
type Item = { amount: string };
export function cartTotal(items: Item[]) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"q_b07_type_as_type_only", "src/lib/cart.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "dependencies": {
    "react": "^18.3.1",
    "react-dom": "^18.3.1"
  },
  "devDependencies": {
    "vite": "^5.4.0",
    "typescript": "^5.5.0"
  }
}`}, []int{4}, `import { type as } from 'express';
type Item = { amount: string };
export function cartTotal(items: Item[]) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"q_b08_type_default_as_named", "src/lib/cart.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "dependencies": {
    "react": "^18.3.1",
    "react-dom": "^18.3.1"
  },
  "devDependencies": {
    "vite": "^5.4.0",
    "typescript": "^5.5.0"
  }
}`}, []int{4}, `import { type default as Express } from 'express';
type Item = { amount: string };
export function cartTotal(items: Item[]) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"q_b09_use_client_type_next_server", "lib/cart.ts", []string{""}, nil, []int{6}, `'use client'
import type { NextRequest } from 'next/server'
import { type NextResponse } from 'next/server.js'
type Item = { amount: string };
export function cartTotal(items: Item[]) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"q_b10_arrow_regex_backtick_then_snippet", "src/lib/cart.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "dependencies": {
    "react": "^18.3.1",
    "react-dom": "^18.3.1"
  },
  "devDependencies": {
    "vite": "^5.4.0",
    "typescript": "^5.5.0"
  }
}`}, []int{7}, "const isTick = (s: string) => /`/.test(s)\nexport const doc = `\nimport fs from 'node:fs'\n`\ntype Item = { amount: string };\nexport function cartTotal(items: Item[]) {\n  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);\n  return total;\n}\n"},
		{"q_b11_block_comment_backtick_snippet", "src/lib/cart.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "dependencies": {
    "react": "^18.3.1",
    "react-dom": "^18.3.1"
  },
  "devDependencies": {
    "vite": "^5.4.0",
    "typescript": "^5.5.0"
  }
}`}, []int{7}, "/* `\nimport fs from 'node:fs'\n` */\nimport { z } from 'zod'\ntype Item = { amount: string };\nexport function cartTotal(items: Item[]) {\n  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);\n  return total;\n}\n"},
		{"q_b12_directive_with_import_text", "src/lib/cart.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "dependencies": {
    "react": "^18.3.1",
    "react-dom": "^18.3.1"
  },
  "devDependencies": {
    "vite": "^5.4.0",
    "typescript": "^5.5.0"
  }
}`}, []int{5}, `'import fs from "node:fs"'
import { z } from 'zod'
type Item = { amount: string };
export function cartTotal(items: Item[]) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"q_b13_jsx_fragment_js_mixed", "src/Cart.js", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "dependencies": {
    "react": "^18.3.1",
    "react-dom": "^18.3.1"
  },
  "devDependencies": {
    "vite": "^5.4.0",
    "typescript": "^5.5.0"
  }
}`}, []int{3}, `import { readFileSync } from 'node:fs';
export function Cart({ items }) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return <>{total}</>;
}
`},
		{"q_b14_paren_regex_slash_then_import_snippet", "src/lib/cart.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "dependencies": {
    "react": "^18.3.1",
    "react-dom": "^18.3.1"
  },
  "devDependencies": {
    "vite": "^5.4.0",
    "typescript": "^5.5.0"
  }
}`}, []int{7}, "if (location.hash) /'/.test(location.hash)\nconst doc = 'x'; const s = `\nimport fs from 'node:fs'\n`\ntype Item = { amount: string };\nexport function cartTotal(items: Item[]) {\n  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);\n  return total;\n}\n"},
		{"q_b15_use_server_then_template_tag", "lib/cart.ts", []string{""}, nil, []int{5}, "'use server'\n`x${1}`\ntype Item = { amount: string };\nexport function cartTotal(items: Item[]) {\n  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);\n  return total;\n}\n"},
		{"q_b16_use_server_then_comment_then_paren", "lib/cart.ts", []string{""}, nil, []int{6}, `'use server' /* c */
// note
(window as any).x = 1
type Item = { amount: string };
export function cartTotal(items: Item[]) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"q_c01_declarator_without_init", "tools/sum.js", nil, map[string]string{"": `{
  "private": true
}`}, []int{5}, `let a = require('./a'), b;
const fs = require('node:fs');
const lots = [];
const fee = 0.05;
const revenue = lots.reduce((s, lot) => s + lot.price * lot.count * (1 - fee), 0);
`},
		{"q_c02_assign_after_let", "tools/sum.js", nil, map[string]string{"": `{
  "private": true
}`}, []int{5}, `let fs
fs = require('node:fs')
const lots = [];
const fee = 0.05;
const revenue = lots.reduce((s, lot) => s + lot.price * lot.count * (1 - fee), 0);
`},
		{"q_c03_require_member_called", "tools/sum.js", nil, map[string]string{"": `{
  "private": true
}`}, []int{5}, `const cfg = require('./cfg').load();
const fs = require('node:fs');
const lots = [];
const fee = 0.05;
const revenue = lots.reduce((s, lot) => s + lot.price * lot.count * (1 - fee), 0);
`},
		{"q_c04_require_plus_require", "tools/sum.js", nil, map[string]string{"": `{
  "private": true
}`}, []int{4}, `const both = require('./a') + require('node:fs');
const lots = [];
const fee = 0.05;
const revenue = lots.reduce((s, lot) => s + lot.price * lot.count * (1 - fee), 0);
`},
		{"q_c05_if_require", "tools/sum.js", nil, map[string]string{"": `{
  "private": true
}`}, []int{4}, `if (typeof window === 'undefined') require('node:fs');
const lots = [];
const fee = 0.05;
const revenue = lots.reduce((s, lot) => s + lot.price * lot.count * (1 - fee), 0);
`},
		{"q_c06_string_named_reexport", "tools/sum.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module"
}`}, []int{6}, `export { "a-b" as ab } from './x';
import fs from 'node:fs';
type Lot = { price: number; count: number };
const lots: Lot[] = [];
const fee = 0.05;
const revenue = lots.reduce((s, lot) => s + lot.price * lot.count * (1 - fee), 0);
`},
		{"q_c07_enum_between", "tools/sum.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module"
}`}, []int{7}, `import a from './a';
enum Cur { USD }
import fs from 'node:fs';
type Lot = { price: number; count: number };
const lots: Lot[] = [];
const fee = 0.05;
const revenue = lots.reduce((s, lot) => s + lot.price * lot.count * (1 - fee), 0);
`},
		{"q_c08_double_quoted_use_server_after_import", "app/actions.ts", []string{""}, nil, []int{7}, `import { z } from 'zod'

"use server"
type Lot = { price: number; count: number };
const lots: Lot[] = [];
const fee = 0.05;
const revenue = lots.reduce((s, lot) => s + lot.price * lot.count * (1 - fee), 0);
`},
		{"q_c09_use_server_after_expression", "app/actions.ts", []string{""}, nil, []int{6}, `console.log(1)
'use server'
type Lot = { price: number; count: number };
const lots: Lot[] = [];
const fee = 0.05;
const revenue = lots.reduce((s, lot) => s + lot.price * lot.count * (1 - fee), 0);
`},
		{"q_c10_require_template_spanning_lines", "tools/sum.js", nil, map[string]string{"": `{
  "private": true
}`}, []int{6}, "const t = require(`./a\n`)\nconst fs = require('node:fs')\nconst lots = [];\nconst fee = 0.05;\nconst revenue = lots.reduce((s, lot) => s + lot.price * lot.count * (1 - fee), 0);\n"},
		{"q_g01_rest_destructure_node", "tools/sum.js", nil, map[string]string{"": `{
  "private": true
}`}, []int{4}, `const { readFileSync, ...fsRest } = require('node:fs');
const lots = [];
const fee = 0.05;
const revenue = lots.reduce((s, lot) => s + lot.price * lot.count * (1 - fee), 0);
`},
		{"q_g02_default_value_destructure", "tools/sum.js", nil, map[string]string{"": `{
  "private": true
}`}, []int{4}, `const { readFile = null } = require('node:fs/promises');
const lots = [];
const fee = 0.05;
const revenue = lots.reduce((s, lot) => s + lot.price * lot.count * (1 - fee), 0);
`},
		{"q_g03_optional_member", "tools/sum.js", nil, map[string]string{"": `{
  "private": true
}`}, []int{4}, `const fsp = require('node:fs')?.promises;
const lots = [];
const fee = 0.05;
const revenue = lots.reduce((s, lot) => s + lot.price * lot.count * (1 - fee), 0);
`},
		{"q_g04_annotated_require", "tools/sum.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module"
}`}, []int{5}, `const fs: typeof import('node:fs') = require('node:fs');
type Lot = { price: number; count: number };
const lots: Lot[] = [];
const fee = 0.05;
const revenue = lots.reduce((s, lot) => s + lot.price * lot.count * (1 - fee), 0);
`},
		{"q_g05_import_defer", "tools/sum.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module"
}`}, nil, `import defer * as fs from 'node:fs';
type Lot = { price: number; count: number };
const lots: Lot[] = [];
const fee = 0.05;
const revenue = lots.reduce((s, lot) => s + lot.price * lot.count * (1 - fee), 0);
`},
		{"q_g06_require_called_express", "tools/sum.js", nil, map[string]string{"": `{
  "private": true
}`}, []int{4}, `const app = require('express')();
const lots = [];
const fee = 0.05;
const revenue = lots.reduce((s, lot) => s + lot.price * lot.count * (1 - fee), 0);
`},
		{"q_s01_comment_quotes_backticks_between", "tools/sum.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module"
}`}, nil, "/**\n * It's a `tool`, \"quoted\"\n */\nimport a from './a.js' /* it's */\n// don't `\nimport { readFileSync } from 'node:fs'\ntype Lot = { price: number; count: number };\nconst lots: Lot[] = [];\nconst fee = 0.05;\nconst revenue = lots.reduce((s, lot) => s + lot.price * lot.count * (1 - fee), 0);\n"},
		{"q_s02_multiline_node_import_comments_trailing_comma", "tools/sum.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module"
}`}, nil, `import {
  // reader
  readFileSync, /* writer */ writeFileSync,
} from "node:fs"
type Lot = { price: number; count: number };
const lots: Lot[] = [];
const fee = 0.05;
const revenue = lots.reduce((s, lot) => s + lot.price * lot.count * (1 - fee), 0);
`},
		{"q_s03_comma_first_declarators", "tools/sum.js", nil, map[string]string{"": `{
  "private": true
}`}, nil, `'use strict'
var path = require('path')
  , fs = require("node:fs")
  , util = require('util');
const lots = [];
const fee = 0.05;
const revenue = lots.reduce((s, lot) => s + lot.price * lot.count * (1 - fee), 0);
`},
		{"q_s04_attr_on_next_line_then_require", "tools/sum.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module"
}`}, nil, `import data from './d.json'
  with { type: 'json' }
const { Pool } = require('pg')
type Lot = { price: number; count: number };
const lots: Lot[] = [];
const fee = 0.05;
const revenue = lots.reduce((s, lot) => s + lot.price * lot.count * (1 - fee), 0);
`},
		{"q_s05_type_star_as_reexport_then_node", "tools/sum.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module"
}`}, nil, `export type * as T from './types';
export * from './money';
import process from 'node:process';
type Lot = { price: number; count: number };
const lots: Lot[] = [];
const fee = 0.05;
const revenue = lots.reduce((s, lot) => s + lot.price * lot.count * (1 - fee), 0);
`},
		{"q_s06_default_named_type_comma_multiline", "tools/sum.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module"
}`}, nil, `import
  type,
  { readFileSync }
  from 'node:fs';
type Lot = { price: number; count: number };
const lots: Lot[] = [];
const fee = 0.05;
const revenue = lots.reduce((s, lot) => s + lot.price * lot.count * (1 - fee), 0);
`},
		{"q_s07_type_as_as_value", "tools/sum.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module"
}`}, nil, `import { type as as } from 'node:util';
type Lot = { price: number; count: number };
const lots: Lot[] = [];
const fee = 0.05;
const revenue = lots.reduce((s, lot) => s + lot.price * lot.count * (1 - fee), 0);
`},
		{"q_s08_express_deep_subpath", "tools/sum.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module"
}`}, nil, `import Router from 'express/lib/router/index.js';
type Lot = { price: number; count: number };
const lots: Lot[] = [];
const fee = 0.05;
const revenue = lots.reduce((s, lot) => s + lot.price * lot.count * (1 - fee), 0);
`},
		{"q_s09_use_server_trailing_comment_then_comment_lines", "app/actions.ts", []string{""}, nil, nil, `'use server' // actions
// all money math here
type Lot = { price: number; count: number };
const lots: Lot[] = [];
const fee = 0.05;
const revenue = lots.reduce((s, lot) => s + lot.price * lot.count * (1 - fee), 0);
`},
		{"q_s10_use_server_after_license_and_use_strict", "app/actions.ts", []string{""}, nil, nil, `/*! (c) x */
'use strict'
"use server";
type Lot = { price: number; count: number };
const lots: Lot[] = [];
const fee = 0.05;
const revenue = lots.reduce((s, lot) => s + lot.price * lot.count * (1 - fee), 0);
`},
		{"q_s11_bom_comment_use_server", "app/actions.ts", []string{""}, nil, nil, "\ufeff// actions\n'use server'\ntype Lot = { price: number; count: number };\nconst lots: Lot[] = [];\nconst fee = 0.05;\nconst revenue = lots.reduce((s, lot) => s + lot.price * lot.count * (1 - fee), 0);\n"},
		{"q_s12_use_server_then_plusplus_asi", "app/actions.ts", []string{""}, nil, []int{6}, `'use server'
++globalThis.calls
type Lot = { price: number; count: number };
const lots: Lot[] = [];
const fee = 0.05;
const revenue = lots.reduce((s, lot) => s + lot.price * lot.count * (1 - fee), 0);
`},
		{"q_s13_require_bracket_member_next_line", "tools/sum.js", nil, map[string]string{"": `{
  "private": true
}`}, nil, `const fsp = require("node:fs")
  ["promises"]
const lots = [];
const fee = 0.05;
const revenue = lots.reduce((s, lot) => s + lot.price * lot.count * (1 - fee), 0);
`},
		{"q_s14_bare_requires_no_semi_template", "tools/sum.js", nil, map[string]string{"": `{
  "private": true
}`}, nil, "require('./env')\nrequire('dotenv/config')\nrequire(`node:process`)\nconst lots = [];\nconst fee = 0.05;\nconst revenue = lots.reduce((s, lot) => s + lot.price * lot.count * (1 - fee), 0);\n"},
		{"q_s15_import_type_equals_then_value", "tools/sum.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module"
}`}, nil, `import type T = require('./t');
import fs = require("node:fs");
type Lot = { price: number; count: number };
const lots: Lot[] = [];
const fee = 0.05;
const revenue = lots.reduce((s, lot) => s + lot.price * lot.count * (1 - fee), 0);
`},
		{"q_s16_reexport_with_attr_then_node", "tools/sum.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module"
}`}, nil, `export { default as prices } from './p.json' with { type: 'json' };
import 'node:process'
type Lot = { price: number; count: number };
const lots: Lot[] = [];
const fee = 0.05;
const revenue = lots.reduce((s, lot) => s + lot.price * lot.count * (1 - fee), 0);
`},
		{"q_s17_minified_one_line_header", "tools/sum.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module"
}`}, nil, `import a from"./a";import{type T}from"./t";const fs=require("node:fs");
type Lot = { price: number; count: number };
const lots: Lot[] = [];
const fee = 0.05;
const revenue = lots.reduce((s, lot) => s + lot.price * lot.count * (1 - fee), 0);
`},
		{"q_s18_monorepo_top_dir_named_app", "app/web/app/api/cart/route.ts", []string{"app/web"}, map[string]string{"": `{"private": true, "workspaces": ["app/*"]}`}, nil, `type Item = { amount: string };
export function cartTotal(items: Item[]) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"q_s19_nested_pkg_src_pages_api", "web/src/pages/api/cart.ts", []string{"web"}, nil, nil, `type Item = { amount: string };
export function cartTotal(items: Item[]) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"q_b17_root_next_app_dir_workspace_route_ts", "app/mobile/src/navigation/route.ts", []string{""}, map[string]string{"app/mobile": `{"private": true, "dependencies": {"expo": "51", "react-native": "0.74"}}`}, []int{3}, `type Item = { amount: string };
export function cartTotal(items: Item[]) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"q_b18_root_next_src_app_widget_route_js", "src/app/widget/lib/route.js", []string{""}, map[string]string{"src/app/widget": `{"private": true, "type": "module", "dependencies": {"react": "^18.3.1", "react-dom": "^18.3.1"}, "devDependencies": {"vite": "^5.4.0", "typescript": "^5.5.0"}}`}, []int{2}, `export function cartTotal(items) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"q_b19_use_server_then_question_dot_free_line", "lib/cart.ts", []string{""}, nil, []int{5}, `'use server'
  ?? console.log('x');
type Item = { amount: string };
export function cartTotal(items: Item[]) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"r_b01_use_server_then_nullish", "lib/cart.ts", []string{""}, nil, []int{5}, `'use server'
  ?? fallback
type Item = { amount: string };
export function cartTotal(items: Item[]) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"r_b02_use_server_then_comma", "lib/cart.ts", []string{""}, nil, []int{5}, `"use server"
, init()
type Item = { amount: string };
export function cartTotal(items: Item[]) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"r_b03_use_server_then_ternary", "lib/cart.ts", []string{""}, nil, []int{5}, `'use server'
  ? a() : b()
type Item = { amount: string };
export function cartTotal(items: Item[]) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"r_b04_use_server_then_index", "lib/cart.ts", []string{""}, nil, []int{5}, `'use server'
[0] === 'u' && init()
type Item = { amount: string };
export function cartTotal(items: Item[]) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"r_b05_use_server_then_division", "lib/cart.ts", []string{""}, nil, []int{5}, `'use server'
/ 2
type Item = { amount: string };
export function cartTotal(items: Item[]) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"r_b06_two_strings_then_or", "lib/cart.ts", []string{""}, nil, []int{6}, `'use client'
'use server'
|| fallback
type Item = { amount: string };
export function cartTotal(items: Item[]) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"r_b07_type_default_as_type_spec", "src/lib/cart.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "dependencies": {
    "react": "^18.3.1",
    "react-dom": "^18.3.1"
  },
  "devDependencies": {
    "vite": "^5.4.0",
    "typescript": "^5.6.0"
  }
}
`}, []int{4}, `import { type default as Express } from 'express'
type Item = { amount: string };
export function cartTotal(items: Item[]) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"r_b08_backslash_end_attr_then_template_snippet src/lib/c.json", "src/lib/c.json", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "dependencies": {
    "react": "^18.3.1",
    "react-dom": "^18.3.1"
  },
  "devDependencies": {
    "vite": "^5.4.0",
    "typescript": "^5.6.0"
  }
}
`}, nil, `{}
`},
		{"r_b08_backslash_end_attr_then_template_snippet src/lib/cart.ts", "src/lib/cart.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "dependencies": {
    "react": "^18.3.1",
    "react-dom": "^18.3.1"
  },
  "devDependencies": {
    "vite": "^5.4.0",
    "typescript": "^5.6.0"
  }
}
`}, []int{8}, "import cfg from './c.json' with { type: 'json' }\nconst win = 'C:\\\\'\nconst help = `\nimport { readFileSync } from 'node:fs'\n`\ntype Item = { amount: string };\nexport function cartTotal(items: Item[]) {\n  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);\n  return total;\n}\n"},
		{"r_b09_string_import_after_type_imports", "src/lib/cart.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "dependencies": {
    "react": "^18.3.1",
    "react-dom": "^18.3.1"
  },
  "devDependencies": {
    "vite": "^5.4.0",
    "typescript": "^5.6.0"
  }
}
`}, []int{6}, `import type { Request } from 'express'
import type { Pool } from 'pg'
"import { readFileSync } from 'node:fs'"
type Item = { amount: string };
export function cartTotal(items: Item[]) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"r_b10_comment_require_after_require src/lib/cart.js", "src/lib/cart.js", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "dependencies": {
    "react": "^18.3.1",
    "react-dom": "^18.3.1"
  },
  "devDependencies": {
    "vite": "^5.4.0",
    "typescript": "^5.6.0"
  }
}
`}, []int{4}, `const fmt = require('./fmt') // require('express')
/* const fs = require('node:fs') */
export function cartTotal(items) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"r_b10_comment_require_after_require src/lib/fmt.js", "src/lib/fmt.js", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "dependencies": {
    "react": "^18.3.1",
    "react-dom": "^18.3.1"
  },
  "devDependencies": {
    "vite": "^5.4.0",
    "typescript": "^5.6.0"
  }
}
`}, nil, `module.exports = {};
`},
		{"r_b11_conditional_require_window", "src/lib/cart.js", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "dependencies": {
    "react": "^18.3.1",
    "react-dom": "^18.3.1"
  },
  "devDependencies": {
    "vite": "^5.4.0",
    "typescript": "^5.6.0"
  }
}
`}, []int{3}, `const fs = typeof window === 'undefined' ? require('node:fs') : null
export function cartTotal(items) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"r_b12_electron_window_require", "src/lib/cart.js", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "dependencies": {
    "react": "^18.3.1",
    "react-dom": "^18.3.1"
  },
  "devDependencies": {
    "vite": "^5.4.0",
    "typescript": "^5.6.0"
  }
}
`}, []int{3}, `const fs = window.require('node:fs')
export function cartTotal(items) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"r_b13_import_string_named_specifier_express src/lib/cart.ts", "src/lib/cart.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "dependencies": {
    "react": "^18.3.1",
    "react-dom": "^18.3.1"
  },
  "devDependencies": {
    "vite": "^5.4.0",
    "typescript": "^5.6.0"
  }
}
`}, []int{5}, `import { "type" as kind } from './kinds'
import type { Request } from 'express'
type Item = { amount: string };
export function cartTotal(items: Item[]) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"r_b13_import_string_named_specifier_express src/lib/kinds.ts", "src/lib/kinds.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "dependencies": {
    "react": "^18.3.1",
    "react-dom": "^18.3.1"
  },
  "devDependencies": {
    "vite": "^5.4.0",
    "typescript": "^5.6.0"
  }
}
`}, nil, `const t = 1; export { t as "type" };
`},
		{"r_b14_koa_compose_pg_format_lookalikes", "src/lib/cart.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "dependencies": {
    "react": "^18.3.1",
    "react-dom": "^18.3.1"
  },
  "devDependencies": {
    "vite": "^5.4.0",
    "typescript": "^5.6.0"
  }
}
`}, []int{6}, `import compose from 'koa-compose'
import format from 'pg-format'
import e from 'express-validator/lib/x'
type Item = { amount: string };
export function cartTotal(items: Item[]) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"r_b15_type_import_newline_from_attr", "src/lib/cart.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "dependencies": {
    "react": "^18.3.1",
    "react-dom": "^18.3.1"
  },
  "devDependencies": {
    "vite": "^5.4.0",
    "typescript": "^5.6.0"
  }
}
`}, []int{9}, `import type {
  Request
}
from
'express'
with { 'resolution-mode': 'import' }
type Item = { amount: string };
export function cartTotal(items: Item[]) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"r_c01_namespace_alias_between tools/ns.ts", "tools/ns.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "devDependencies": {
    "typescript": "^5.6.0",
    "@types/node": "^22.0.0"
  }
}
`}, nil, `export namespace inner { export const x = 1 }
`},
		{"r_c01_namespace_alias_between tools/report.ts", "tools/report.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "devDependencies": {
    "typescript": "^5.6.0",
    "@types/node": "^22.0.0"
  }
}
`}, []int{6}, `import * as ns from './ns'
import Alias = ns.inner
import { readFileSync } from 'node:fs'
type Item = { amount: string };
export function cartTotal(items: Item[]) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"r_c02_require_as_cast", "tools/report.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "devDependencies": {
    "typescript": "^5.6.0",
    "@types/node": "^22.0.0"
  }
}
`}, []int{4}, `const fs = require('node:fs') as typeof import('node:fs')
type Item = { amount: string };
export function cartTotal(items: Item[]) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"r_c03_require_non_null", "tools/report.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "devDependencies": {
    "typescript": "^5.6.0",
    "@types/node": "^22.0.0"
  }
}
`}, []int{4}, `const fs = require('node:fs')!
type Item = { amount: string };
export function cartTotal(items: Item[]) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"r_c04_namespace_between tools/a.ts", "tools/a.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "devDependencies": {
    "typescript": "^5.6.0",
    "@types/node": "^22.0.0"
  }
}
`}, nil, `export const a = 1;
`},
		{"r_c04_namespace_between tools/report.ts", "tools/report.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "devDependencies": {
    "typescript": "^5.6.0",
    "@types/node": "^22.0.0"
  }
}
`}, []int{6}, `import { a } from './a'
namespace Local { export const x = 1 }
import { readFileSync } from 'node:fs'
type Item = { amount: string };
export function cartTotal(items: Item[]) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"r_c05_decorator_class_between tools/a.ts", "tools/a.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "devDependencies": {
    "typescript": "^5.6.0",
    "@types/node": "^22.0.0"
  }
}
`}, nil, `export const a = 1;
`},
		{"r_c05_decorator_class_between tools/report.ts", "tools/report.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "devDependencies": {
    "typescript": "^5.6.0",
    "@types/node": "^22.0.0"
  }
}
`}, []int{7}, `import { a } from './a'
@sealed
class Box {}
import { readFileSync } from 'node:fs'
type Item = { amount: string };
export function cartTotal(items: Item[]) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"r_c06_void_require", "scripts/sum.js", nil, map[string]string{"": `{
  "private": true
}
`}, []int{3}, `void require('node:fs')
function cartTotal(items) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
module.exports = { cartTotal };
`},
		{"r_c07_export_star_as_node_only", "tools/report.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "devDependencies": {
    "typescript": "^5.6.0",
    "@types/node": "^22.0.0"
  }
}
`}, []int{4}, `export * as fs from 'node:fs';
type Item = { amount: string };
export function cartTotal(items: Item[]) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"r_c08_label_then_require", "scripts/sum.js", nil, map[string]string{"": `{
  "private": true
}
`}, []int{4}, `start: ;
const fs = require('node:fs')
function cartTotal(items) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
module.exports = { cartTotal };
`},
		{"r_g01_ts_elided_value_syntax_type_import", "src/lib/cart.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "dependencies": {
    "react": "^18.3.1",
    "react-dom": "^18.3.1"
  },
  "devDependencies": {
    "vite": "^5.4.0",
    "typescript": "^5.6.0"
  }
}
`}, nil, `import { Request } from 'express'
export type Req = Request
type Item = { amount: string };
export function cartTotal(items: Item[]) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"r_g02_flow_import_typeof", "src/lib/cart.js", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "dependencies": {
    "react": "^18.3.1",
    "react-dom": "^18.3.1"
  },
  "devDependencies": {
    "vite": "^5.4.0",
    "typescript": "^5.6.0"
  }
}
`}, []int{4}, `// @flow
import typeof FS from 'node:fs'
export function cartTotal(items) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"r_g03_hoisted_local_require", "src/lib/cart.js", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "dependencies": {
    "react": "^18.3.1",
    "react-dom": "^18.3.1"
  },
  "devDependencies": {
    "vite": "^5.4.0",
    "typescript": "^5.6.0"
  }
}
`}, nil, `const store = require('node:fs')
function require(name) { return window.__modules[name] }
export function cartTotal(items) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"r_g04_nbsp_after_import", "tools/report.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "devDependencies": {
    "typescript": "^5.6.0",
    "@types/node": "^22.0.0"
  }
}
`}, []int{4}, `import { readFileSync } from 'node:fs'
type Item = { amount: string };
export function cartTotal(items: Item[]) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"r_g05_require_computed_template_node", "scripts/sum.js", nil, map[string]string{"": `{
  "private": true
}
`}, []int{3}, "const fs = require(`node:${'fs'}`)\nfunction cartTotal(items) {\n  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);\n  return total;\n}\nmodule.exports = { cartTotal };\n"},
		{"r_g06_reexport_named_from_node", "tools/report.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "devDependencies": {
    "typescript": "^5.6.0",
    "@types/node": "^22.0.0"
  }
}
`}, []int{4}, `export { readFileSync } from 'node:fs'
type Item = { amount: string };
export function cartTotal(items: Item[]) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"r_r01_src_pkg_type_module_route", "src/app/api/sum/route.ts", []string{""}, map[string]string{"src": `{"type": "module"}
`}, []int{3}, `type Item = { amount: string };
export function cartTotal(items: Item[]) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"r_r02_root_pages_and_src_pages_api pages/index.tsx", "pages/index.tsx", []string{""}, nil, nil, `export default function P() { return <p>x</p>; }
`},
		{"r_r03_web_subdir_src_pages_api_js", "web/src/pages/api/sum.js", []string{"web"}, map[string]string{"": `{"private": true, "workspaces": ["web"]}
`}, nil, `export function cartTotal(items) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"r_r04_bom_package_json_next", "pages/api/sum.ts", nil, map[string]string{"": "\ufeff{\"private\": true, \"dependencies\": {\"next\": \"15.0.3\", \"react\": \"^19.0.0\", \"react-dom\": \"^19.0.0\"}}\n"}, []int{3}, `type Item = { amount: string };
export function cartTotal(items: Item[]) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"r_r05_route_group_js", "app/(shop)/api/sum/route.js", []string{""}, nil, nil, `export function cartTotal(items) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"r_r06_catch_all_pages_api", "src/pages/api/[...slug].ts", []string{""}, nil, nil, `type Item = { amount: string };
export function cartTotal(items: Item[]) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"r_r07_vite_pkg_under_next_root", "admin/src/app/api/route.ts", []string{""}, map[string]string{"admin": `{"private": true, "type": "module", "dependencies": {"react": "^18.3.1", "react-dom": "^18.3.1"}, "devDependencies": {"vite": "^5.4.0", "typescript": "^5.6.0"}}
`}, []int{3}, `type Item = { amount: string };
export function cartTotal(items: Item[]) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"r_r08_locale_segment_route", "src/app/[locale]/api/route.ts", []string{""}, nil, nil, `type Item = { amount: string };
export function cartTotal(items: Item[]) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"r_s01_line_comment_glob_star_then_node", "tools/report.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "devDependencies": {
    "typescript": "^5.6.0",
    "@types/node": "^22.0.0"
  }
}
`}, nil, `// scans src/**/*.ts and writes a report
import { readFileSync } from 'node:fs';
type Item = { amount: string };
export function cartTotal(items: Item[]) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"r_s02_line_comment_trailing_backslash_then_node", "tools/report.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "devDependencies": {
    "typescript": "^5.6.0",
    "@types/node": "^22.0.0"
  }
}
`}, nil, `// output goes to C:\reports\
import { readFileSync } from 'node:fs';
type Item = { amount: string };
export function cartTotal(items: Item[]) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"r_s03_comment_before_semicolon_same_line tools/a.ts", "tools/a.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "devDependencies": {
    "typescript": "^5.6.0",
    "@types/node": "^22.0.0"
  }
}
`}, nil, `export const a = 1;
`},
		{"r_s03_comment_before_semicolon_same_line tools/b.ts", "tools/b.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "devDependencies": {
    "typescript": "^5.6.0",
    "@types/node": "^22.0.0"
  }
}
`}, nil, `export const b = 1;
`},
		{"r_s03_comment_before_semicolon_same_line tools/report.ts", "tools/report.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "devDependencies": {
    "typescript": "^5.6.0",
    "@types/node": "^22.0.0"
  }
}
`}, nil, `import { a } from './a' /* local */ ;
import { b } from './b' // trailing
import { readFileSync } from 'node:fs'
type Item = { amount: string };
export function cartTotal(items: Item[]) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"r_s04_cr_only_line_ends", "tools/report.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "devDependencies": {
    "typescript": "^5.6.0",
    "@types/node": "^22.0.0"
  }
}
`}, []int{1}, "import { a } from './a'\rimport { readFileSync } from 'node:fs'\rtype Item = { amount: string };\rexport function cartTotal(items: Item[]) {\r  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);\r  return total;\r}\r"},
		{"r_s05_export_type_star_then_node tools/report.ts", "tools/report.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "devDependencies": {
    "typescript": "^5.6.0",
    "@types/node": "^22.0.0"
  }
}
`}, nil, `export type * from './types';
export type * as T from './types';
import { readFileSync } from 'node:fs';
type Item = { amount: string };
export function cartTotal(items: Item[]) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"r_s05_export_type_star_then_node tools/types.ts", "tools/types.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "devDependencies": {
    "typescript": "^5.6.0",
    "@types/node": "^22.0.0"
  }
}
`}, nil, `export type Z = 1;
`},
		{"r_s06_esm_import_then_cjs_require_fastify server/a.ts", "server/a.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "devDependencies": {
    "typescript": "^5.6.0",
    "@types/node": "^22.0.0"
  }
}
`}, nil, `export const a = 1;
`},
		{"r_s06_esm_import_then_cjs_require_fastify server/sum.ts", "server/sum.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "devDependencies": {
    "typescript": "^5.6.0",
    "@types/node": "^22.0.0"
  }
}
`}, nil, `import { a } from './a';
export * from './a';
const { fastify } = require('fastify');
type Item = { amount: string };
export function cartTotal(items: Item[]) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"r_s07_use_server_crlf_async_function", "app/actions/cart.ts", []string{""}, nil, nil, "\ufeff'use server'\r\n\r\nasync function audit() {}\r\ntype Item = { amount: string };\r\nexport function cartTotal(items: Item[]) {\r\n  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);\r\n  return total;\r\n}\r\n"},
		{"r_s08_use_server_then_declare", "app/actions/cart.ts", []string{""}, nil, nil, `"use server"
declare const audit: (n: number) => void
type Item = { amount: string };
export function cartTotal(items: Item[]) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"r_s09_use_server_then_enum", "app/actions/cart.ts", []string{""}, nil, nil, `'use server'
enum Mode { A, B }
type Item = { amount: string };
export function cartTotal(items: Item[]) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"r_s10_use_server_then_interface_no_semi", "app/actions/cart.ts", []string{""}, nil, nil, `'use server'

interface Row { id: string }
type Item = { amount: string };
export function cartTotal(items: Item[]) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"r_s11_type_default_as_value_with_type_spec", "tools/report.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "devDependencies": {
    "typescript": "^5.6.0",
    "@types/node": "^22.0.0"
  }
}
`}, nil, `import {
  type default as Fs,
  readFileSync,
} from 'node:fs'
type Item = { amount: string };
export function cartTotal(items: Item[]) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"r_s12_cjs_strict_member_chain_bracket_template scripts/a.js", "scripts/a.js", nil, map[string]string{"": `{
  "private": true
}
`}, nil, `module.exports = { default: 1 };
`},
		{"r_s12_cjs_strict_member_chain_bracket_template scripts/sum.js", "scripts/sum.js", nil, map[string]string{"": `{
  "private": true
}
`}, nil, "'use strict'\nconst a = require('./a')[`default`]\nconst http = require(\"node:http\")\nfunction cartTotal(items) {\n  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);\n  return total;\n}\nmodule.exports = { cartTotal };\n"},
		{"r_s13_import_equals_then_esm_then_node", "tools/report.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "devDependencies": {
    "typescript": "^5.6.0",
    "@types/node": "^22.0.0"
  }
}
`}, nil, `import path = require('path')
import type { Stats } from 'node:fs'
import { readFileSync } from 'node:fs'
type Item = { amount: string };
export function cartTotal(items: Item[]) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"r_s14_koa_subpath_require", "server/sum.js", nil, map[string]string{"": `{
  "private": true
}
`}, nil, `const Router = require('koa/lib/application')
function cartTotal(items) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
module.exports = { cartTotal };
`},
		{"r_s15_jsdoc_with_close_in_text_then_node", "tools/report.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "devDependencies": {
    "typescript": "^5.6.0",
    "@types/node": "^22.0.0"
  }
}
`}, nil, "/**\n * Reads 'lots.json' (see \"docs\"), writes `out`.\n * @param {string} p - path, e.g. \"a/*\"\n */\nimport { readFileSync } from 'node:fs'\ntype Item = { amount: string };\nexport function cartTotal(items: Item[]) {\n  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);\n  return total;\n}\n"},
		{"r_m01_zx_dollar_import_then_node", "scripts/sum.ts", nil, map[string]string{"": `{ "private": true, "type": "module" }
`}, nil, `import { $ } from 'zx'
import { readFileSync } from 'node:fs'
type Item = { amount: string };
export function cartTotal(items: Item[]) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"r_m02_require_member_dollar_then_node", "scripts/sum.js", nil, map[string]string{"": `{ "private": true }
`}, nil, `const query = require('./dom').$query
const fs = require('node:fs')
function cartTotal(items) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
module.exports = { cartTotal };
`},
		{"r_t01_ticket_example", "tools/report.ts", nil, map[string]string{"": `{ "private": true, "type": "module" }
`}, nil, `#!/usr/bin/env node
// CLI reads prices from JSON, sums the revenue and writes a file; no browser.
import { readFileSync, writeFileSync } from "node:fs";

type Lot = { price: number; count: number };
const lots = JSON.parse(readFileSync(process.argv[2] ?? "lots.json", "utf8")) as Lot[];
const fee = 0.05;
const revenue = lots.reduce((sum, lot) => sum + lot.price * lot.count * (1 - fee), 0);
writeFileSync(process.argv[3] ?? "out.json", JSON.stringify({ revenue: Math.round(revenue) }));
`},
		{"t_b01_attr_value_with_import_text src/lib/c.json", "src/lib/c.json", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "dependencies": {
    "react": "^18.3.1",
    "react-dom": "^18.3.1"
  },
  "devDependencies": {
    "vite": "^5.4.0",
    "typescript": "^5.6.0"
  }
}
`}, nil, `{}
`},
		{"t_b01_attr_value_with_import_text src/lib/cart.ts", "src/lib/cart.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "dependencies": {
    "react": "^18.3.1",
    "react-dom": "^18.3.1"
  },
  "devDependencies": {
    "vite": "^5.4.0",
    "typescript": "^5.6.0"
  }
}
`}, []int{4}, `import cfg from './c.json' with { type: 'json', note: "import fs from 'node:fs'" }
type Item = { amount: string };
export function cartTotal(items: Item[]) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"t_b02_comment_in_braces_with_import_text src/lib/a.ts", "src/lib/a.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "dependencies": {
    "react": "^18.3.1",
    "react-dom": "^18.3.1"
  },
  "devDependencies": {
    "vite": "^5.4.0",
    "typescript": "^5.6.0"
  }
}
`}, nil, `export const a = 1;
`},
		{"t_b02_comment_in_braces_with_import_text src/lib/cart.ts", "src/lib/cart.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "dependencies": {
    "react": "^18.3.1",
    "react-dom": "^18.3.1"
  },
  "devDependencies": {
    "vite": "^5.4.0",
    "typescript": "^5.6.0"
  }
}
`}, []int{5}, `import { /* import fs from 'node:fs' */ a } from './a'
// import { Pool } from 'pg'
type Item = { amount: string };
export function cartTotal(items: Item[]) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"t_b03_require_concat_argument", "src/cart.js", nil, map[string]string{"": `{
  "private": true
}
`}, []int{3}, `const m = require('./a' + "\nimport fs from 'node:fs'")
function cartTotal(items) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
module.exports = { cartTotal };
`},
		{"t_b04_specifiers_containing_node_text src/lib/cart.ts", "src/lib/cart.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "dependencies": {
    "react": "^18.3.1",
    "react-dom": "^18.3.1"
  },
  "devDependencies": {
    "vite": "^5.4.0",
    "typescript": "^5.6.0"
  }
}
`}, []int{7}, `import a from './node:fs'
import b from 'virtual:node:fs'
import c from 'pg-format'
import d from '@fastify/x'
type Item = { amount: string };
export function cartTotal(items: Item[]) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"t_b04_specifiers_containing_node_text src/lib/node:fs.ts", "src/lib/node:fs.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "dependencies": {
    "react": "^18.3.1",
    "react-dom": "^18.3.1"
  },
  "devDependencies": {
    "vite": "^5.4.0",
    "typescript": "^5.6.0"
  }
}
`}, nil, `export default 1;
`},
		{"t_b05_prologue_string_with_import_text src/lib/a.ts", "src/lib/a.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "dependencies": {
    "react": "^18.3.1",
    "react-dom": "^18.3.1"
  },
  "devDependencies": {
    "vite": "^5.4.0",
    "typescript": "^5.6.0"
  }
}
`}, nil, `export const a = 1;
`},
		{"t_b05_prologue_string_with_import_text src/lib/cart.ts", "src/lib/cart.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "dependencies": {
    "react": "^18.3.1",
    "react-dom": "^18.3.1"
  },
  "devDependencies": {
    "vite": "^5.4.0",
    "typescript": "^5.6.0"
  }
}
`}, []int{5}, `'import fs from "node:fs"';
import { a } from './a'
type Item = { amount: string };
export function cartTotal(items: Item[]) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"t_b06_template_hole_in_require_with_node_string", "src/cart.js", nil, map[string]string{"": `{
  "private": true
}
`}, []int{3}, "const m = require(`./locale/${'node:fs'}`)\nfunction cartTotal(items) {\n  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);\n  return total;\n}\nmodule.exports = { cartTotal };\n"},
		{"t_b07_use_client_type_only_next_server", "lib/cart.ts", []string{""}, nil, []int{6}, `'use client'
import type { NextRequest } from 'next/server'
import { useRouter } from 'next/navigation'
type Item = { amount: string };
export function cartTotal(items: Item[]) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"t_b08_type_specifiers_two_and_four_words", "src/lib/cart.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "dependencies": {
    "react": "^18.3.1",
    "react-dom": "^18.3.1"
  },
  "devDependencies": {
    "vite": "^5.4.0",
    "typescript": "^5.6.0"
  }
}
`}, []int{8}, `import { type Request as Req, type Response } from 'express'
import {
	type
	Pool
} from 'pg'
type Item = { amount: string };
export function cartTotal(items: Item[]) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"t_b09_type_as_specifier", "src/lib/cart.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "dependencies": {
    "react": "^18.3.1",
    "react-dom": "^18.3.1"
  },
  "devDependencies": {
    "vite": "^5.4.0",
    "typescript": "^5.6.0"
  }
}
`}, []int{5}, `import { type as } from 'express'
import { type as as as } from 'pg'
type Item = { amount: string };
export function cartTotal(items: Item[]) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"t_b10_use_server_member_call_next_line", "lib/cart.ts", []string{""}, nil, []int{5}, `'use server'
.split(' ').forEach(init)
type Item = { amount: string };
export function cartTotal(items: Item[]) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"t_b11_use_client_semicolon_then_use_server_plus", "lib/cart.ts", []string{""}, nil, []int{5}, `'use client'; 'use server'
+ suffix
type Item = { amount: string };
export function cartTotal(items: Item[]) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"t_b12_use_server_comment_then_plus", "lib/cart.ts", []string{""}, nil, []int{5}, `'use server' // marker
  + suffix
type Item = { amount: string };
export function cartTotal(items: Item[]) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"t_b13_use_server_use_strict_then_plus", "lib/cart.ts", []string{""}, nil, []int{6}, `'use server'
'use strict'
+ suffix
type Item = { amount: string };
export function cartTotal(items: Item[]) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"t_b14_type_only_multiline_node", "src/lib/cart.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "dependencies": {
    "react": "^18.3.1",
    "react-dom": "^18.3.1"
  },
  "devDependencies": {
    "vite": "^5.4.0",
    "typescript": "^5.6.0"
  }
}
`}, []int{9}, `import type {
  Stats,
  Dirent,
} from 'node:fs'
import { type Readable } from 'node:stream'
export type { NextRequest } from 'next/server'
type Item = { amount: string };
export function cartTotal(items: Item[]) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"t_b15_value_reexport_next_server", "src/lib/cart.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "dependencies": {
    "react": "^18.3.1",
    "react-dom": "^18.3.1"
  },
  "devDependencies": {
    "vite": "^5.4.0",
    "typescript": "^5.6.0"
  }
}
`}, []int{5}, `export { NextResponse } from 'next/server'
export * from 'node:events'
type Item = { amount: string };
export function cartTotal(items: Item[]) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"t_b16_arrow_regex_backtick_then_template_snippet_after_header src/lib/a.ts", "src/lib/a.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "dependencies": {
    "react": "^18.3.1",
    "react-dom": "^18.3.1"
  },
  "devDependencies": {
    "vite": "^5.4.0",
    "typescript": "^5.6.0"
  }
}
`}, nil, `export const a = 1;
`},
		{"t_b16_arrow_regex_backtick_then_template_snippet_after_header src/lib/cart.ts", "src/lib/cart.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "dependencies": {
    "react": "^18.3.1",
    "react-dom": "^18.3.1"
  },
  "devDependencies": {
    "vite": "^5.4.0",
    "typescript": "^5.6.0"
  }
}
`}, []int{8}, "import { a } from './a'\nconst tick = (s: string) => /`/.test(s)\nconst help = `\nimport { readFileSync } from 'node:fs'\n`\ntype Item = { amount: string };\nexport function cartTotal(items: Item[]) {\n  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);\n  return total;\n}\n"},
		{"t_b17_paren_regex_quote_then_import_line src/lib/a.ts", "src/lib/a.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "dependencies": {
    "react": "^18.3.1",
    "react-dom": "^18.3.1"
  },
  "devDependencies": {
    "vite": "^5.4.0",
    "typescript": "^5.6.0"
  }
}
`}, nil, `export const a = 1;
`},
		{"t_b17_paren_regex_quote_then_import_line src/lib/cart.ts", "src/lib/cart.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "dependencies": {
    "react": "^18.3.1",
    "react-dom": "^18.3.1"
  },
  "devDependencies": {
    "vite": "^5.4.0",
    "typescript": "^5.6.0"
  }
}
`}, []int{7}, `import { a } from './a'
if (a) /'/.test('x')
const help = '\
import fs from "node:fs"'
type Item = { amount: string };
export function cartTotal(items: Item[]) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"t_b18_import_text_in_block_comment_closing_in_string src/lib/a.ts", "src/lib/a.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "dependencies": {
    "react": "^18.3.1",
    "react-dom": "^18.3.1"
  },
  "devDependencies": {
    "vite": "^5.4.0",
    "typescript": "^5.6.0"
  }
}
`}, nil, `export const a = 1;
`},
		{"t_b18_import_text_in_block_comment_closing_in_string src/lib/cart.ts", "src/lib/cart.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "dependencies": {
    "react": "^18.3.1",
    "react-dom": "^18.3.1"
  },
  "devDependencies": {
    "vite": "^5.4.0",
    "typescript": "^5.6.0"
  }
}
`}, []int{5}, `import { a } from './a'
/* see '*/ const s = 'x' /*' */
type Item = { amount: string };
export function cartTotal(items: Item[]) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"t_b19_regex_with_comment_chars_after_import src/lib/a.ts", "src/lib/a.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "dependencies": {
    "react": "^18.3.1",
    "react-dom": "^18.3.1"
  },
  "devDependencies": {
    "vite": "^5.4.0",
    "typescript": "^5.6.0"
  }
}
`}, nil, `export const a = 1;
`},
		{"t_b19_regex_with_comment_chars_after_import src/lib/cart.ts", "src/lib/cart.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "dependencies": {
    "react": "^18.3.1",
    "react-dom": "^18.3.1"
  },
  "devDependencies": {
    "vite": "^5.4.0",
    "typescript": "^5.6.0"
  }
}
`}, nil, "import { a } from './a'\n/[/*]/.test(location.hash) && a\nconst help = `*/\nimport { readFileSync } from 'node:fs'\n`\ntype Item = { amount: string };\nexport function cartTotal(items: Item[]) {\n  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);\n  return total;\n}\n"},
		{"t_b20_line_continuation_prologue src/lib/a.ts", "src/lib/a.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "dependencies": {
    "react": "^18.3.1",
    "react-dom": "^18.3.1"
  },
  "devDependencies": {
    "vite": "^5.4.0",
    "typescript": "^5.6.0"
  }
}
`}, nil, `export const a = 1;
`},
		{"t_b20_line_continuation_prologue src/lib/cart.ts", "src/lib/cart.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "dependencies": {
    "react": "^18.3.1",
    "react-dom": "^18.3.1"
  },
  "devDependencies": {
    "vite": "^5.4.0",
    "typescript": "^5.6.0"
  }
}
`}, []int{6}, `'use \
server'
import { a } from './a'
type Item = { amount: string };
export function cartTotal(items: Item[]) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"t_c01_dotenv_config_call_then_express", "server/sum.js", nil, map[string]string{"": `{
  "private": true
}
`}, []int{4}, `require('dotenv').config()
const express = require('express')
function cartTotal(items) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
module.exports = { cartTotal };
`},
		{"t_c02_type_alias_between tools/a.ts", "tools/a.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "devDependencies": {
    "typescript": "^5.6.0",
    "@types/node": "^22.0.0"
  }
}
`}, nil, `export const a = 1; export default 1;
`},
		{"t_c02_type_alias_between tools/report.ts", "tools/report.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "devDependencies": {
    "typescript": "^5.6.0",
    "@types/node": "^22.0.0"
  }
}
`}, []int{6}, `import { a } from './a'
type Row = { id: string }
import { readFileSync } from 'node:fs'
type Item = { amount: string };
export function cartTotal(items: Item[]) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"t_c03_declare_global_between tools/a.ts", "tools/a.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "devDependencies": {
    "typescript": "^5.6.0",
    "@types/node": "^22.0.0"
  }
}
`}, nil, `export const a = 1; export default 1;
`},
		{"t_c03_declare_global_between tools/report.ts", "tools/report.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "devDependencies": {
    "typescript": "^5.6.0",
    "@types/node": "^22.0.0"
  }
}
`}, []int{6}, `import { a } from './a'
declare global { var x: number }
import { readFileSync } from 'node:fs'
type Item = { amount: string };
export function cartTotal(items: Item[]) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"t_c04_directive_after_import tools/a.ts", "tools/a.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "devDependencies": {
    "typescript": "^5.6.0",
    "@types/node": "^22.0.0"
  }
}
`}, nil, `export const a = 1; export default 1;
`},
		{"t_c04_directive_after_import tools/report.ts", "tools/report.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "devDependencies": {
    "typescript": "^5.6.0",
    "@types/node": "^22.0.0"
  }
}
`}, []int{6}, `import { a } from './a'
'use server'
import { readFileSync } from 'node:fs'
type Item = { amount: string };
export function cartTotal(items: Item[]) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"t_c05_local_export_between tools/a.ts", "tools/a.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "devDependencies": {
    "typescript": "^5.6.0",
    "@types/node": "^22.0.0"
  }
}
`}, nil, `export const a = 1; export default 1;
`},
		{"t_c05_local_export_between tools/report.ts", "tools/report.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "devDependencies": {
    "typescript": "^5.6.0",
    "@types/node": "^22.0.0"
  }
}
`}, []int{6}, `import { a } from './a'
export { a }
import { readFileSync } from 'node:fs'
type Item = { amount: string };
export function cartTotal(items: Item[]) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"t_c06_require_called_debug_then_pg", "server/sum.js", nil, map[string]string{"": `{
  "private": true
}
`}, []int{4}, `const debug = require('debug')('app')
const { Pool } = require('pg')
function cartTotal(items) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
module.exports = { cartTotal };
`},
		{"t_c07_require_or_default server/a.js", "server/a.js", nil, map[string]string{"": `{
  "private": true
}
`}, nil, `module.exports = 1;
`},
		{"t_c07_require_or_default server/sum.js", "server/sum.js", nil, map[string]string{"": `{
  "private": true
}
`}, []int{4}, `const a = require('./a') || {}
const http = require('node:http')
function cartTotal(items) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
module.exports = { cartTotal };
`},
		{"t_c08_module_exports_require server/a.js", "server/a.js", nil, map[string]string{"": `{
  "private": true
}
`}, nil, `module.exports = 1;
`},
		{"t_c08_module_exports_require server/sum.js", "server/sum.js", nil, map[string]string{"": `{
  "private": true
}
`}, []int{4}, `module.exports.x = require('./a')
const http = require('node:http')
function cartTotal(items) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
module.exports = { cartTotal };
`},
		{"t_c09_await_dynamic_import_then_node tools/a.ts", "tools/a.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "devDependencies": {
    "typescript": "^5.6.0",
    "@types/node": "^22.0.0"
  }
}
`}, nil, `export const a = 1; export default 1;
`},
		{"t_c09_await_dynamic_import_then_node tools/report.ts", "tools/report.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "devDependencies": {
    "typescript": "^5.6.0",
    "@types/node": "^22.0.0"
  }
}
`}, []int{5}, `const { a } = await import('./a')
import { readFileSync } from 'node:fs'
type Item = { amount: string };
export function cartTotal(items: Item[]) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"t_c10_directive_semicolon_next_line", "tools/report.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "devDependencies": {
    "typescript": "^5.6.0",
    "@types/node": "^22.0.0"
  }
}
`}, []int{6}, `'use strict'
;
import { readFileSync } from 'node:fs'
type Item = { amount: string };
export function cartTotal(items: Item[]) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"t_c11_export_const_require_node", "server/sum.js", nil, map[string]string{"": `{
  "private": true
}
`}, []int{3}, `exports.fs = require('node:fs')
function cartTotal(items) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
module.exports = { cartTotal };
`},
		{"t_c12_require_node_called", "server/sum.js", nil, map[string]string{"": `{
  "private": true
}
`}, []int{3}, `const p = require('node:path').join(__dirname, 'x')
function cartTotal(items) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
module.exports = { cartTotal };
`},
		{"t_c13_line_comment_ends_at_u2028 tools/a.ts", "tools/a.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "devDependencies": {
    "typescript": "^5.6.0",
    "@types/node": "^22.0.0"
  }
}
`}, nil, `export const a = 1; export default 1;
`},
		{"t_c13_line_comment_ends_at_u2028 tools/report.ts", "tools/report.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "devDependencies": {
    "typescript": "^5.6.0",
    "@types/node": "^22.0.0"
  }
}
`}, []int{5}, "import { a } from './a' // note\u2028init()\nimport { readFileSync } from 'node:fs'\ntype Item = { amount: string };\nexport function cartTotal(items: Item[]) {\n  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);\n  return total;\n}\n"},
		{"t_c14_require_optional_member", "server/sum.js", nil, map[string]string{"": `{
  "private": true
}
`}, []int{3}, `const p = require('node:fs')?.promises
function cartTotal(items) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
module.exports = { cartTotal };
`},
		{"t_c15_import_after_label_statement_in_esm tools/a.ts", "tools/a.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "devDependencies": {
    "typescript": "^5.6.0",
    "@types/node": "^22.0.0"
  }
}
`}, nil, `export const a = 1; export default 1;
`},
		{"t_c15_import_after_label_statement_in_esm tools/report.ts", "tools/report.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "devDependencies": {
    "typescript": "^5.6.0",
    "@types/node": "^22.0.0"
  }
}
`}, []int{6}, `import { a } from './a'
if (a) {}
import { readFileSync } from 'node:fs'
type Item = { amount: string };
export function cartTotal(items: Item[]) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"t_r01_monorepo_src_app_shadowed_by_app apps/web/app/page.tsx", "apps/web/app/page.tsx", []string{"apps/web"}, map[string]string{"": `{"private": true, "type": "module", "name": "ui"}
`}, nil, `export default function P() { return null }
`},
		{"t_r02_monorepo_src_pages_shadowed_by_pages_file apps/web/pages", "apps/web/pages", []string{"apps/web"}, nil, nil, `not a directory
`},
		{"t_r03_monorepo_src_app_route_root_has_pages apps/web/pages/index.tsx", "apps/web/pages/index.tsx", []string{"apps/web"}, nil, nil, `export default function P() { return null }
`},
		{"t_r03_monorepo_src_app_route_root_has_pages apps/web/src/app/api/x/route.ts", "apps/web/src/app/api/x/route.ts", []string{"apps/web"}, nil, nil, `type Item = { amount: string };
export function cartTotal(items: Item[]) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"t_r04_nested_type_module_pkg_in_src", "web/src/app/api/route.ts", []string{"web"}, map[string]string{"web/src": `{"type": "module"}
`}, []int{3}, `type Item = { amount: string };
export function cartTotal(items: Item[]) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"t_r05_route_mjs", "app/api/route.mjs", []string{""}, nil, []int{2}, `function cartTotal(items) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
export { cartTotal };
`},
		{"t_r06_next_dev_dependency_pages_api", "pages/api/sum.ts", []string{""}, nil, nil, `type Item = { amount: string };
export function cartTotal(items: Item[]) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"t_r07_package_json_invalid", "pages/api/sum.ts", nil, map[string]string{"": `{ "dependencies": { "next": "15" }, }
`}, []int{3}, `type Item = { amount: string };
export function cartTotal(items: Item[]) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"t_r08_app_file_shadows_src_app app", "app", []string{""}, nil, nil, `binary
`},
		{"t_r09_route_dts_like_name", "app/api/myroute.ts", []string{""}, nil, []int{3}, `type Item = { amount: string };
export function cartTotal(items: Item[]) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"t_r10_pages_api_root_file_not_dir", "pages/api.ts", []string{""}, nil, []int{3}, `type Item = { amount: string };
export function cartTotal(items: Item[]) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"t_s01_multiline_named_with_line_comments_trailing_comma tools/a.ts", "tools/a.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "devDependencies": {
    "typescript": "^5.6.0",
    "@types/node": "^22.0.0"
  }
}
`}, nil, `export const a = 1; export default 1;
`},
		{"t_s01_multiline_named_with_line_comments_trailing_comma tools/report.ts", "tools/report.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "devDependencies": {
    "typescript": "^5.6.0",
    "@types/node": "^22.0.0"
  }
}
`}, nil, `import {
  a, // first
  // between
  default as b, /* x */
} from './a'
import { readFileSync } from 'node:fs'
type Item = { amount: string };
export function cartTotal(items: Item[]) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"t_s02_assert_no_space_then_cjs_express server/c.json", "server/c.json", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "devDependencies": {
    "typescript": "^5.6.0",
    "@types/node": "^22.0.0"
  }
}
`}, nil, `{}
`},
		{"t_s02_assert_no_space_then_cjs_express server/sum.ts", "server/sum.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "devDependencies": {
    "typescript": "^5.6.0",
    "@types/node": "^22.0.0"
  }
}
`}, nil, `import cfg from './c.json' assert{type:'json'}
const express = require('express')
type Item = { amount: string };
export function cartTotal(items: Item[]) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"t_s03_reexport_default_as_then_server_only lib/a.ts", "lib/a.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "devDependencies": {
    "typescript": "^5.6.0",
    "@types/node": "^22.0.0"
  }
}
`}, nil, `export const b = 1; export default 1;
`},
		{"t_s03_reexport_default_as_then_server_only lib/sum.ts", "lib/sum.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "devDependencies": {
    "typescript": "^5.6.0",
    "@types/node": "^22.0.0"
  }
}
`}, nil, `export { default as A, b as c } from './a';
export {} from './a'
import 'server-only'
type Item = { amount: string };
export function cartTotal(items: Item[]) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"t_s04_import_type_equals_then_value_equals", "tools/report.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "devDependencies": {
    "typescript": "^5.6.0",
    "@types/node": "^22.0.0"
  }
}
`}, nil, `import type P = require('pg')
import fs = require('node:fs')
type Item = { amount: string };
export function cartTotal(items: Item[]) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"t_s05_member_chain_two_declarators_then_pg server/a.js", "server/a.js", nil, map[string]string{"": `{
  "private": true
}
`}, nil, `module.exports = { b: { c: 1 }, x: 2 };
`},
		{"t_s05_member_chain_two_declarators_then_pg server/sum.js", "server/sum.js", nil, map[string]string{"": `{
  "private": true
}
`}, nil, `var a = require('./a').b.c, b = require('./a')["x"]
const { Pool } = require('pg')
function cartTotal(items) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
module.exports = { cartTotal };
`},
		{"t_s06_crlf_tabs_block_comment_lines_comment_in_parens scripts/a.js", "scripts/a.js", nil, map[string]string{"": `{
  "private": true
}
`}, nil, `module.exports = 1;
`},
		{"t_s06_crlf_tabs_block_comment_lines_comment_in_parens scripts/sum.js", "scripts/sum.js", nil, map[string]string{"": `{
  "private": true
}
`}, nil, "'use strict'\r\n/* one\r\n   two */\r\n\tconst\ta\t=\trequire( /* a */ './a' )\r\nconst http = require( /* h */ 'node:http' )\r\nfunction cartTotal(items) {\r\n  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);\r\n  return total;\r\n}\r\nmodule.exports = { cartTotal };\r\n"},
		{"t_s07_tabs_everywhere", "tools/report.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "devDependencies": {
    "typescript": "^5.6.0",
    "@types/node": "^22.0.0"
  }
}
`}, nil, `import	fs	from	"node:fs"	;
type Item = { amount: string };
export function cartTotal(items: Item[]) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"t_s08_two_statements_one_line tools/a.ts", "tools/a.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "devDependencies": {
    "typescript": "^5.6.0",
    "@types/node": "^22.0.0"
  }
}
`}, nil, `export const a = 1;
`},
		{"t_s08_two_statements_one_line tools/report.ts", "tools/report.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "devDependencies": {
    "typescript": "^5.6.0",
    "@types/node": "^22.0.0"
  }
}
`}, nil, `import type { A } from './t'; import { a } from './a'; import fs from 'node:fs'
type Item = { amount: string };
export function cartTotal(items: Item[]) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"t_s08_two_statements_one_line tools/t.ts", "tools/t.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "devDependencies": {
    "typescript": "^5.6.0",
    "@types/node": "^22.0.0"
  }
}
`}, nil, `export type A = 1;
`},
		{"t_s09_default_and_namespace_then_side_effect_node tools/a.ts", "tools/a.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "devDependencies": {
    "typescript": "^5.6.0",
    "@types/node": "^22.0.0"
  }
}
`}, nil, `export const a = 1; export default 1;
`},
		{"t_s09_default_and_namespace_then_side_effect_node tools/report.ts", "tools/report.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "devDependencies": {
    "typescript": "^5.6.0",
    "@types/node": "^22.0.0"
  }
}
`}, nil, `import x, * as y from './a'
import 'node:process'
type Item = { amount: string };
export function cartTotal(items: Item[]) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"t_s10_bare_requires_no_semicolons scripts/a.js", "scripts/a.js", nil, map[string]string{"": `{
  "private": true
}
`}, nil, `module.exports = 1;
`},
		{"t_s10_bare_requires_no_semicolons scripts/sum.js", "scripts/sum.js", nil, map[string]string{"": `{
  "private": true
}
`}, nil, `require('./a')
require('./a')
const http = require('node:http')
function cartTotal(items) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
module.exports = { cartTotal };
`},
		{"t_s11_multiline_attr_with_comments_then_node tools/c.json", "tools/c.json", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "devDependencies": {
    "typescript": "^5.6.0",
    "@types/node": "^22.0.0"
  }
}
`}, nil, `{}
`},
		{"t_s11_multiline_attr_with_comments_then_node tools/report.ts", "tools/report.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "devDependencies": {
    "typescript": "^5.6.0",
    "@types/node": "^22.0.0"
  }
}
`}, nil, `import cfg from './c.json' with {
  // json
  type: 'json', /* only */
}
import { createServer } from 'node:http'
type Item = { amount: string };
export function cartTotal(items: Item[]) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"t_s12_every_token_on_own_line_require", "scripts/sum.js", nil, map[string]string{"": `{
  "private": true
}
`}, nil, `const
{ readFileSync }
=
require
(
'node:fs'
)
function cartTotal(items) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
module.exports = { cartTotal };
`},
		{"t_s13_let_newline_equals", "scripts/sum.js", nil, map[string]string{"": `{
  "private": true
}
`}, nil, `let fs
  = require('node:fs')
function cartTotal(items) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
module.exports = { cartTotal };
`},
		{"t_s14_directives_with_comments_between_then_node", "tools/report.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "devDependencies": {
    "typescript": "^5.6.0",
    "@types/node": "^22.0.0"
  }
}
`}, nil, `'use strict' // a
/* b */ "use client"
// c
import fs from 'node:fs'
type Item = { amount: string };
export function cartTotal(items: Item[]) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"t_s15_bom_strict_semicolon_then_mysql2_subpath", "scripts/sum.js", nil, map[string]string{"": `{
  "private": true
}
`}, nil, "\ufeff'use strict';\n// db\nconst mysql = require('mysql2/promise')\nfunction cartTotal(items) {\n  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);\n  return total;\n}\nmodule.exports = { cartTotal };\n"},
		{"t_s16_string_with_double_slash_and_star_then_node tools/dir/a/*x.ts", "tools/dir/a/*x.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "devDependencies": {
    "typescript": "^5.6.0",
    "@types/node": "^22.0.0"
  }
}
`}, nil, `export default 1;
`},
		{"t_s16_string_with_double_slash_and_star_then_node tools/report.ts", "tools/report.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "devDependencies": {
    "typescript": "^5.6.0",
    "@types/node": "^22.0.0"
  }
}
`}, nil, `import a from './dir//a/*x'
import fs from 'node:fs'
type Item = { amount: string };
export function cartTotal(items: Item[]) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"t_s17_comment_slash_star_slash_between tools/a.ts", "tools/a.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "devDependencies": {
    "typescript": "^5.6.0",
    "@types/node": "^22.0.0"
  }
}
`}, nil, `export const a = 1; export default 1;
`},
		{"t_s17_comment_slash_star_slash_between tools/report.ts", "tools/report.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "devDependencies": {
    "typescript": "^5.6.0",
    "@types/node": "^22.0.0"
  }
}
`}, nil, "import { a } from './a' /*/ comment with ' and ` /*/\nimport fs from 'node:fs'\ntype Item = { amount: string };\nexport function cartTotal(items: Item[]) {\n  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);\n  return total;\n}\n"},
		{"t_s18_line_comment_with_backtick_and_regex tools/a.ts", "tools/a.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "devDependencies": {
    "typescript": "^5.6.0",
    "@types/node": "^22.0.0"
  }
}
`}, nil, `export const a = 1; export default 1;
`},
		{"t_s18_line_comment_with_backtick_and_regex tools/report.ts", "tools/report.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "devDependencies": {
    "typescript": "^5.6.0",
    "@types/node": "^22.0.0"
  }
}
`}, nil, "import { a } from './a' // see /`/ and (x) => /'/\nimport fs from 'node:fs'\ntype Item = { amount: string };\nexport function cartTotal(items: Item[]) {\n  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);\n  return total;\n}\n"},
		{"t_s19_next_headers_after_type_import_and_reexport lib/a.ts", "lib/a.ts", []string{""}, nil, nil, `export const a = 1;
`},
		{"t_s19_next_headers_after_type_import_and_reexport lib/session.ts", "lib/session.ts", []string{""}, nil, nil, `import type { NextRequest } from 'next/server'
export * from './a'
import { cookies } from 'next/headers'
type Item = { amount: string };
export function cartTotal(items: Item[]) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"t_s20_import_equals_value_with_tabs", "tools/report.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "devDependencies": {
    "typescript": "^5.6.0",
    "@types/node": "^22.0.0"
  }
}
`}, nil, `import	fs	=	require	(	'node:fs'	)
type Item = { amount: string };
export function cartTotal(items: Item[]) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"t_s21_empty_braces_then_node_same_stmt_semicolons tools/a.ts", "tools/a.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "devDependencies": {
    "typescript": "^5.6.0",
    "@types/node": "^22.0.0"
  }
}
`}, nil, `export const a = 1; export default 1;
`},
		{"t_s21_empty_braces_then_node_same_stmt_semicolons tools/report.ts", "tools/report.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "devDependencies": {
    "typescript": "^5.6.0",
    "@types/node": "^22.0.0"
  }
}
`}, nil, `import {} from './a';;
import {readFileSync as read,} from"node:fs";
type Item = { amount: string };
export function cartTotal(items: Item[]) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"t_b16b_arrow_regex_backtick_snippet_after_money src/lib/a.ts", "src/lib/a.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "dependencies": {
    "react": "^18.3.1",
    "react-dom": "^18.3.1"
  },
  "devDependencies": {
    "vite": "^5.4.0",
    "typescript": "^5.6.0"
  }
}
`}, nil, `export const a = 1;
`},
		{"t_b16b_arrow_regex_backtick_snippet_after_money src/lib/cart.ts", "src/lib/cart.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "dependencies": {
    "react": "^18.3.1",
    "react-dom": "^18.3.1"
  },
  "devDependencies": {
    "vite": "^5.4.0",
    "typescript": "^5.6.0"
  }
}
`}, []int{4}, "import { a } from './a'\ntype Item = { amount: string };\nexport function cartTotal(items: Item[]) {\n  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);\n  return total;\n}\nconst tick = (s: string) => /`/.test(s)\nconst help = `\nimport { readFileSync } from 'node:fs'\n`\n"},
		{"t_b19b_regex_comment_chars_snippet_after_money src/lib/a.ts", "src/lib/a.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "dependencies": {
    "react": "^18.3.1",
    "react-dom": "^18.3.1"
  },
  "devDependencies": {
    "vite": "^5.4.0",
    "typescript": "^5.6.0"
  }
}
`}, nil, `export const a = 1;
`},
		{"t_b19b_regex_comment_chars_snippet_after_money src/lib/cart.ts", "src/lib/cart.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "dependencies": {
    "react": "^18.3.1",
    "react-dom": "^18.3.1"
  },
  "devDependencies": {
    "vite": "^5.4.0",
    "typescript": "^5.6.0"
  }
}
`}, []int{4}, "import { a } from './a'\ntype Item = { amount: string };\nexport function cartTotal(items: Item[]) {\n  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);\n  return total;\n}\n/[/*]/.test(location.hash) && a\nconst help = `*/\nimport { readFileSync } from 'node:fs'\n`\n"},
		{"t_b21_line_comment_ends_at_lone_cr_template_snippet src/lib/a.ts", "src/lib/a.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "dependencies": {
    "react": "^18.3.1",
    "react-dom": "^18.3.1"
  },
  "devDependencies": {
    "vite": "^5.4.0",
    "typescript": "^5.6.0"
  }
}
`}, nil, `export const a = 1;
`},
		{"t_b21_line_comment_ends_at_lone_cr_template_snippet src/lib/cart.ts", "src/lib/cart.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "dependencies": {
    "react": "^18.3.1",
    "react-dom": "^18.3.1"
  },
  "devDependencies": {
    "vite": "^5.4.0",
    "typescript": "^5.6.0"
  }
}
`}, []int{7}, "import { a } from './a' // note\rconst help = `\nimport { readFileSync } from 'node:fs'\n`\n// `\ntype Item = { amount: string };\nexport function cartTotal(items: Item[]) {\n  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);\n  return total;\n}\n"},
		{"t_b21_line_comment_ends_at_u2028_template_snippet src/lib/a.ts", "src/lib/a.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "dependencies": {
    "react": "^18.3.1",
    "react-dom": "^18.3.1"
  },
  "devDependencies": {
    "vite": "^5.4.0",
    "typescript": "^5.6.0"
  }
}
`}, nil, `export const a = 1;
`},
		{"t_b21_line_comment_ends_at_u2028_template_snippet src/lib/cart.ts", "src/lib/cart.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "dependencies": {
    "react": "^18.3.1",
    "react-dom": "^18.3.1"
  },
  "devDependencies": {
    "vite": "^5.4.0",
    "typescript": "^5.6.0"
  }
}
`}, []int{7}, "import { a } from './a' // note\u2028const help = `\nimport { readFileSync } from 'node:fs'\n`\n// `\ntype Item = { amount: string };\nexport function cartTotal(items: Item[]) {\n  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);\n  return total;\n}\n"},
		{"t_b21_line_comment_ends_at_u2029_template_snippet src/lib/a.ts", "src/lib/a.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "dependencies": {
    "react": "^18.3.1",
    "react-dom": "^18.3.1"
  },
  "devDependencies": {
    "vite": "^5.4.0",
    "typescript": "^5.6.0"
  }
}
`}, nil, `export const a = 1;
`},
		{"t_b21_line_comment_ends_at_u2029_template_snippet src/lib/cart.ts", "src/lib/cart.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "dependencies": {
    "react": "^18.3.1",
    "react-dom": "^18.3.1"
  },
  "devDependencies": {
    "vite": "^5.4.0",
    "typescript": "^5.6.0"
  }
}
`}, []int{7}, "import { a } from './a' // note\u2029const help = `\nimport { readFileSync } from 'node:fs'\n`\n// `\ntype Item = { amount: string };\nexport function cartTotal(items: Item[]) {\n  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);\n  return total;\n}\n"},
		{"t_b22_block_free_line_comment_lone_cr_use_server_text", "lib/cart.ts", []string{""}, nil, []int{7}, "// header\rconst s = `\n'use server';\n`\n// `\ntype Item = { amount: string };\nexport function cartTotal(items: Item[]) {\n  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);\n  return total;\n}\n"},
		{"t_b22_block_free_line_comment_u2028_use_server_text", "lib/cart.ts", []string{""}, nil, []int{7}, "// header\u2028const s = `\n'use server';\n`\n// `\ntype Item = { amount: string };\nexport function cartTotal(items: Item[]) {\n  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);\n  return total;\n}\n"},
		{"t_b22_block_free_line_comment_u2029_use_server_text", "lib/cart.ts", []string{""}, nil, []int{7}, "// header\u2029const s = `\n'use server';\n`\n// `\ntype Item = { amount: string };\nexport function cartTotal(items: Item[]) {\n  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);\n  return total;\n}\n"},
		{"k_b01_u2028_inside_import_statement src/lib/a.ts", "src/lib/a.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "dependencies": {
    "react": "^18.3.1",
    "react-dom": "^18.3.1"
  },
  "devDependencies": {
    "vite": "^5.4.0",
    "typescript": "^5.6.0"
  }
}
`}, nil, `export const a = 1;
`},
		{"k_b01_u2028_inside_import_statement src/lib/cart.ts", "src/lib/cart.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "dependencies": {
    "react": "^18.3.1",
    "react-dom": "^18.3.1"
  },
  "devDependencies": {
    "vite": "^5.4.0",
    "typescript": "^5.6.0"
  }
}
`}, []int{6}, "import { a, // note\u2028 } from './a'; /*\n} from 'node:fs';\n// */\ntype Item = { amount: string };\nexport function cartTotal(items: Item[]) {\n  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);\n  return total;\n}\n"},
		{"k_b02_u2029_inside_require_statement src/lib/a.js", "src/lib/a.js", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "dependencies": {
    "react": "^18.3.1",
    "react-dom": "^18.3.1"
  },
  "devDependencies": {
    "vite": "^5.4.0",
    "typescript": "^5.6.0"
  }
}
`}, nil, `module.exports = 1;
`},
		{"k_b02_u2029_inside_require_statement src/lib/cart.js", "src/lib/cart.js", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "dependencies": {
    "react": "^18.3.1",
    "react-dom": "^18.3.1"
  },
  "devDependencies": {
    "vite": "^5.4.0",
    "typescript": "^5.6.0"
  }
}
`}, []int{5}, "const a = require( // x\u2029 './a'); /*\n'node:fs')\n// */\nfunction cartTotal(items) {\n  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);\n  return total;\n}\nmodule.exports = { cartTotal };\n"},
		{"k_b03_lone_cr_inside_require_template", "src/lib/cart.js", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "dependencies": {
    "react": "^18.3.1",
    "react-dom": "^18.3.1"
  },
  "devDependencies": {
    "vite": "^5.4.0",
    "typescript": "^5.6.0"
  }
}
`}, []int{5}, "const a = // c\r`\nrequire('node:fs')\n`; // `\nfunction cartTotal(items) {\n  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);\n  return total;\n}\nmodule.exports = { cartTotal };\n"},
		{"k_b04_u2028_inside_side_effect_import src/lib/a.ts", "src/lib/a.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "dependencies": {
    "react": "^18.3.1",
    "react-dom": "^18.3.1"
  },
  "devDependencies": {
    "vite": "^5.4.0",
    "typescript": "^5.6.0"
  }
}
`}, nil, `export const a = 1;
`},
		{"k_b04_u2028_inside_side_effect_import src/lib/cart.ts", "src/lib/cart.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "dependencies": {
    "react": "^18.3.1",
    "react-dom": "^18.3.1"
  },
  "devDependencies": {
    "vite": "^5.4.0",
    "typescript": "^5.6.0"
  }
}
`}, []int{6}, "import // c\u2028 './a'; /*\n'node:fs'\n// */\ntype Item = { amount: string };\nexport function cartTotal(items: Item[]) {\n  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);\n  return total;\n}\n"},
		{"k_b05_u2028_inside_second_declarator src/lib/a.js", "src/lib/a.js", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "dependencies": {
    "react": "^18.3.1",
    "react-dom": "^18.3.1"
  },
  "devDependencies": {
    "vite": "^5.4.0",
    "typescript": "^5.6.0"
  }
}
`}, nil, `module.exports = 1;
`},
		{"k_b05_u2028_inside_second_declarator src/lib/cart.js", "src/lib/cart.js", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "dependencies": {
    "react": "^18.3.1",
    "react-dom": "^18.3.1"
  },
  "devDependencies": {
    "vite": "^5.4.0",
    "typescript": "^5.6.0"
  }
}
`}, []int{5}, "const a = require('./a'), b = // c\u2028 1; /*\nrequire('express')\n// */\nfunction cartTotal(items) {\n  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);\n  return total;\n}\nmodule.exports = { cartTotal };\n"},
		{"k_b06_odd_before_sign_after_multibyte src/lib/a.ts", "src/lib/a.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "dependencies": {
    "react": "^18.3.1",
    "react-dom": "^18.3.1"
  },
  "devDependencies": {
    "vite": "^5.4.0",
    "typescript": "^5.6.0"
  }
}
`}, nil, `export const a = 1;
`},
		{"k_b06_odd_before_sign_after_multibyte src/lib/cart.ts", "src/lib/cart.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "dependencies": {
    "react": "^18.3.1",
    "react-dom": "^18.3.1"
  },
  "devDependencies": {
    "vite": "^5.4.0",
    "typescript": "^5.6.0"
  }
}
`}, []int{6}, "import { a } from './a' // ééé€€€日本\u2028; /*\nimport fs from 'node:fs'\n// */\ntype Item = { amount: string };\nexport function cartTotal(items: Item[]) {\n  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);\n  return total;\n}\n"},
		{"k_b07_comments_with_import_text_in_header src/lib/a.ts", "src/lib/a.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "dependencies": {
    "react": "^18.3.1",
    "react-dom": "^18.3.1"
  },
  "devDependencies": {
    "vite": "^5.4.0",
    "typescript": "^5.6.0"
  }
}
`}, nil, `export const a = 1;
`},
		{"k_b07_comments_with_import_text_in_header src/lib/cart.ts", "src/lib/cart.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "dependencies": {
    "react": "^18.3.1",
    "react-dom": "^18.3.1"
  },
  "devDependencies": {
    "vite": "^5.4.0",
    "typescript": "^5.6.0"
  }
}
`}, []int{7}, `import { a } from './a' // import fs from 'node:fs'
/*
import pg from 'pg'
*/
type Item = { amount: string };
export function cartTotal(items: Item[]) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"k_b08_attribute_string_with_import_text src/lib/cart.ts", "src/lib/cart.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "dependencies": {
    "react": "^18.3.1",
    "react-dom": "^18.3.1"
  },
  "devDependencies": {
    "vite": "^5.4.0",
    "typescript": "^5.6.0"
  }
}
`}, []int{4}, `import d from './d.json' with { type: 'json', note: "import fs from 'node:fs'" }
type Item = { amount: string };
export function cartTotal(items: Item[]) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"k_b08_attribute_string_with_import_text src/lib/d.json", "src/lib/d.json", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "dependencies": {
    "react": "^18.3.1",
    "react-dom": "^18.3.1"
  },
  "devDependencies": {
    "vite": "^5.4.0",
    "typescript": "^5.6.0"
  }
}
`}, nil, `{}
`},
		{"k_b09_require_argument_with_import_text src/lib/a.js", "src/lib/a.js", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "dependencies": {
    "react": "^18.3.1",
    "react-dom": "^18.3.1"
  },
  "devDependencies": {
    "vite": "^5.4.0",
    "typescript": "^5.6.0"
  }
}
`}, nil, `module.exports = (x) => x;
`},
		{"k_b09_require_argument_with_import_text src/lib/cart.js", "src/lib/cart.js", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "dependencies": {
    "react": "^18.3.1",
    "react-dom": "^18.3.1"
  },
  "devDependencies": {
    "vite": "^5.4.0",
    "typescript": "^5.6.0"
  }
}
`}, []int{3}, `const a = require('./a')("import fs from 'node:fs'")
function cartTotal(items) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
module.exports = { cartTotal };
`},
		{"k_b10_template_right_after_header src/lib/a.ts", "src/lib/a.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "dependencies": {
    "react": "^18.3.1",
    "react-dom": "^18.3.1"
  },
  "devDependencies": {
    "vite": "^5.4.0",
    "typescript": "^5.6.0"
  }
}
`}, nil, `export const a = 1;
`},
		{"k_b10_template_right_after_header src/lib/cart.ts", "src/lib/cart.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "dependencies": {
    "react": "^18.3.1",
    "react-dom": "^18.3.1"
  },
  "devDependencies": {
    "vite": "^5.4.0",
    "typescript": "^5.6.0"
  }
}
`}, []int{7}, "import { a } from './a'\n`\nimport fs from 'node:fs'\n`\ntype Item = { amount: string };\nexport function cartTotal(items: Item[]) {\n  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);\n  return total;\n}\n"},
		{"k_b11_string_after_header_with_require_text src/lib/a.ts", "src/lib/a.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "dependencies": {
    "react": "^18.3.1",
    "react-dom": "^18.3.1"
  },
  "devDependencies": {
    "vite": "^5.4.0",
    "typescript": "^5.6.0"
  }
}
`}, nil, `export const a = 1;
`},
		{"k_b11_string_after_header_with_require_text src/lib/cart.ts", "src/lib/cart.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "dependencies": {
    "react": "^18.3.1",
    "react-dom": "^18.3.1"
  },
  "devDependencies": {
    "vite": "^5.4.0",
    "typescript": "^5.6.0"
  }
}
`}, []int{5}, `import { a } from './a'
;"require('node:fs')"
type Item = { amount: string };
export function cartTotal(items: Item[]) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"k_b12_lookalike_module_names", "src/lib/cart.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "dependencies": {
    "react": "^18.3.1",
    "react-dom": "^18.3.1"
  },
  "devDependencies": {
    "vite": "^5.4.0",
    "typescript": "^5.6.0"
  }
}
`}, []int{10}, `import { a } from 'pg-format'
import b from '@koa/router'
import c from 'next/server-actions'
import d from 'expressive'
import 'server-only-shim'
import e from './node:fs'
import f from 'nodes:fs'
type Item = { amount: string };
export function cartTotal(items: Item[]) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"k_b13_type_only_with_comments", "src/lib/cart.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "dependencies": {
    "react": "^18.3.1",
    "react-dom": "^18.3.1"
  },
  "devDependencies": {
    "vite": "^5.4.0",
    "typescript": "^5.6.0"
  }
}
`}, []int{6}, `import type /* c */ { Pool } from 'pg'
import type // c
  * as fs from 'node:fs'
type Item = { amount: string };
export function cartTotal(items: Item[]) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"k_b14_type_specifiers_multiline_comments", "src/lib/cart.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "dependencies": {
    "react": "^18.3.1",
    "react-dom": "^18.3.1"
  },
  "devDependencies": {
    "vite": "^5.4.0",
    "typescript": "^5.6.0"
  }
}
`}, []int{7}, `import {
  type Pool, // pool
  type /* x */ Client,
} from 'pg'
type Item = { amount: string };
export function cartTotal(items: Item[]) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"k_b15_regex_with_quote_first", "src/lib/cart.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "dependencies": {
    "react": "^18.3.1",
    "react-dom": "^18.3.1"
  },
  "devDependencies": {
    "vite": "^5.4.0",
    "typescript": "^5.6.0"
  }
}
`}, []int{5}, `/'/.test(document.title)
import fs from 'node:fs'
type Item = { amount: string };
export function cartTotal(items: Item[]) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"k_b16_regex_after_paren_first src/lib/a.ts", "src/lib/a.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "dependencies": {
    "react": "^18.3.1",
    "react-dom": "^18.3.1"
  },
  "devDependencies": {
    "vite": "^5.4.0",
    "typescript": "^5.6.0"
  }
}
`}, nil, `export const a = 1;
`},
		{"k_b16_regex_after_paren_first src/lib/cart.ts", "src/lib/cart.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "dependencies": {
    "react": "^18.3.1",
    "react-dom": "^18.3.1"
  },
  "devDependencies": {
    "vite": "^5.4.0",
    "typescript": "^5.6.0"
  }
}
`}, []int{7}, `if (location.hash) /'/.test(location.hash)
import { a } from './a'
const s = 'x'
import fs from 'node:fs'
type Item = { amount: string };
export function cartTotal(items: Item[]) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"k_b17_arrow_regex_backquote_first src/lib/a.ts", "src/lib/a.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "dependencies": {
    "react": "^18.3.1",
    "react-dom": "^18.3.1"
  },
  "devDependencies": {
    "vite": "^5.4.0",
    "typescript": "^5.6.0"
  }
}
`}, nil, `export const a = 1;
`},
		{"k_b17_arrow_regex_backquote_first src/lib/cart.ts", "src/lib/cart.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "dependencies": {
    "react": "^18.3.1",
    "react-dom": "^18.3.1"
  },
  "devDependencies": {
    "vite": "^5.4.0",
    "typescript": "^5.6.0"
  }
}
`}, []int{8}, "const f = () => /`/\nimport { a } from './a'\nconst s = `\nimport fs from 'node:fs'\n`\ntype Item = { amount: string };\nexport function cartTotal(items: Item[]) {\n  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);\n  return total;\n}\n"},
		{"k_b18_html_close_comment_cjs src/lib/a.js", "src/lib/a.js", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "dependencies": {
    "react": "^18.3.1",
    "react-dom": "^18.3.1"
  },
  "devDependencies": {
    "vite": "^5.4.0",
    "typescript": "^5.6.0"
  }
}
`}, nil, `module.exports = 1;
`},
		{"k_b18_html_close_comment_cjs src/lib/cart.js", "src/lib/cart.js", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "dependencies": {
    "react": "^18.3.1",
    "react-dom": "^18.3.1"
  },
  "devDependencies": {
    "vite": "^5.4.0",
    "typescript": "^5.6.0"
  }
}
`}, []int{4}, `const a = require('./a')
--> const fs = require('node:fs')
function cartTotal(items) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
module.exports = { cartTotal };
`},
		{"k_b19_html_open_comment_cjs src/lib/a.js", "src/lib/a.js", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "dependencies": {
    "react": "^18.3.1",
    "react-dom": "^18.3.1"
  },
  "devDependencies": {
    "vite": "^5.4.0",
    "typescript": "^5.6.0"
  }
}
`}, nil, `module.exports = 1;
`},
		{"k_b19_html_open_comment_cjs src/lib/cart.js", "src/lib/cart.js", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "dependencies": {
    "react": "^18.3.1",
    "react-dom": "^18.3.1"
  },
  "devDependencies": {
    "vite": "^5.4.0",
    "typescript": "^5.6.0"
  }
}
`}, []int{4}, `const a = require('./a');
<!-- const fs = require('node:fs')
function cartTotal(items) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
module.exports = { cartTotal };
`},
		{"k_b20_block_comment_with_odd_then_sign_text src/lib/a.ts", "src/lib/a.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "dependencies": {
    "react": "^18.3.1",
    "react-dom": "^18.3.1"
  },
  "devDependencies": {
    "vite": "^5.4.0",
    "typescript": "^5.6.0"
  }
}
`}, nil, `export const a = 1;
`},
		{"k_b20_block_comment_with_odd_then_sign_text src/lib/cart.ts", "src/lib/cart.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "dependencies": {
    "react": "^18.3.1",
    "react-dom": "^18.3.1"
  },
  "devDependencies": {
    "vite": "^5.4.0",
    "typescript": "^5.6.0"
  }
}
`}, nil, "import { a } from './a' /* \u2028 */\n// \u2029 `\nconst s = 1\ntype Item = { amount: string };\nexport function cartTotal(items: Item[]) {\n  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);\n  return total;\n}\n"},
		{"k_b21_import_with_cr_in_line_comment_inside src/lib/a.ts", "src/lib/a.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "dependencies": {
    "react": "^18.3.1",
    "react-dom": "^18.3.1"
  },
  "devDependencies": {
    "vite": "^5.4.0",
    "typescript": "^5.6.0"
  }
}
`}, nil, `export const a = 1;
`},
		{"k_b21_import_with_cr_in_line_comment_inside src/lib/cart.ts", "src/lib/cart.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "dependencies": {
    "react": "^18.3.1",
    "react-dom": "^18.3.1"
  },
  "devDependencies": {
    "vite": "^5.4.0",
    "typescript": "^5.6.0"
  }
}
`}, []int{7}, "import {\n  a, // first\r} from './a'; /*\n} from 'node:fs'\n// */\ntype Item = { amount: string };\nexport function cartTotal(items: Item[]) {\n  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);\n  return total;\n}\n"},
		{"k_d01_unicode_identifier tools/a.ts", "tools/a.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "devDependencies": {
    "typescript": "^5.6.0",
    "@types/node": "^22.0.0"
  }
}
`}, nil, `export const café = 1;
`},
		{"k_d01_unicode_identifier tools/report.ts", "tools/report.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "devDependencies": {
    "typescript": "^5.6.0",
    "@types/node": "^22.0.0"
  }
}
`}, []int{5}, `import { café } from './a'
import fs from 'node:fs'
type Item = { amount: string };
export function cartTotal(items: Item[]) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"k_d02_string_import_name tools/a.ts", "tools/a.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "devDependencies": {
    "typescript": "^5.6.0",
    "@types/node": "^22.0.0"
  }
}
`}, nil, `const x = 1; export { x as 'a-b' };
`},
		{"k_d02_string_import_name tools/report.ts", "tools/report.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "devDependencies": {
    "typescript": "^5.6.0",
    "@types/node": "^22.0.0"
  }
}
`}, []int{5}, `import { 'a-b' as ab } from './a'
import fs from 'node:fs'
type Item = { amount: string };
export function cartTotal(items: Item[]) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"k_d03_nested_destructuring scripts/a.js", "scripts/a.js", nil, map[string]string{"": `{
  "private": true
}
`}, nil, `module.exports = { a: { b: 1 }, default: { x: 1 } };
`},
		{"k_d03_nested_destructuring scripts/sum.js", "scripts/sum.js", nil, map[string]string{"": `{
  "private": true
}
`}, []int{4}, `const { a: { b } } = require('./a')
const fs = require('node:fs')
function cartTotal(items) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
module.exports = { cartTotal };
`},
		{"k_d04_destructuring_default scripts/a.js", "scripts/a.js", nil, map[string]string{"": `{
  "private": true
}
`}, nil, `module.exports = { a: { b: 1 }, default: { x: 1 } };
`},
		{"k_d04_destructuring_default scripts/sum.js", "scripts/sum.js", nil, map[string]string{"": `{
  "private": true
}
`}, []int{4}, `const { z = 1 } = require('./a')
const fs = require('node:fs')
function cartTotal(items) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
module.exports = { cartTotal };
`},
		{"k_d05_destructuring_rest scripts/a.js", "scripts/a.js", nil, map[string]string{"": `{
  "private": true
}
`}, nil, `module.exports = { a: { b: 1 }, default: { x: 1 } };
`},
		{"k_d05_destructuring_rest scripts/sum.js", "scripts/sum.js", nil, map[string]string{"": `{
  "private": true
}
`}, []int{4}, `const { ...rest } = require('./a')
const fs = require('node:fs')
function cartTotal(items) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
module.exports = { cartTotal };
`},
		{"k_d06_ts_annotated_require tools/a.ts", "tools/a.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "devDependencies": {
    "typescript": "^5.6.0",
    "@types/node": "^22.0.0"
  }
}
`}, nil, `export const a = 1; export default 1;
`},
		{"k_d06_ts_annotated_require tools/report.ts", "tools/report.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "devDependencies": {
    "typescript": "^5.6.0",
    "@types/node": "^22.0.0"
  }
}
`}, []int{5}, `const a: { a: number } = require('./a')
import fs from 'node:fs'
type Item = { amount: string };
export function cartTotal(items: Item[]) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"k_d07_nbsp_between_tokens tools/a.ts", "tools/a.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "devDependencies": {
    "typescript": "^5.6.0",
    "@types/node": "^22.0.0"
  }
}
`}, nil, `export const a = 1; export default 1;
`},
		{"k_d07_nbsp_between_tokens tools/report.ts", "tools/report.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "devDependencies": {
    "typescript": "^5.6.0",
    "@types/node": "^22.0.0"
  }
}
`}, []int{5}, `import a from './a'
import fs from 'node:fs'
type Item = { amount: string };
export function cartTotal(items: Item[]) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"k_d08_vertical_tab_between_tokens tools/a.ts", "tools/a.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "devDependencies": {
    "typescript": "^5.6.0",
    "@types/node": "^22.0.0"
  }
}
`}, nil, `export const a = 1; export default 1;
`},
		{"k_d08_vertical_tab_between_tokens tools/report.ts", "tools/report.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "devDependencies": {
    "typescript": "^5.6.0",
    "@types/node": "^22.0.0"
  }
}
`}, []int{5}, `import` + "\v" + `a from './a'
import fs from 'node:fs'
type Item = { amount: string };
export function cartTotal(items: Item[]) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"k_e01_require_call_closes scripts/a.js", "scripts/a.js", nil, map[string]string{"": `{
  "private": true
}
`}, nil, `module.exports = { a: { b: 1 }, default: { x: 1 } };
`},
		{"k_e01_require_call_closes scripts/sum.js", "scripts/sum.js", nil, map[string]string{"": `{
  "private": true
}
`}, []int{4}, `require('./a').toString()
const express = require('express')
function cartTotal(items) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
module.exports = { cartTotal };
`},
		{"k_e02_type_alias_between tools/a.ts", "tools/a.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "devDependencies": {
    "typescript": "^5.6.0",
    "@types/node": "^22.0.0"
  }
}
`}, nil, `export const a = 1; export default 1;
`},
		{"k_e02_type_alias_between tools/report.ts", "tools/report.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "devDependencies": {
    "typescript": "^5.6.0",
    "@types/node": "^22.0.0"
  }
}
`}, []int{6}, `import a from './a'
type T = string
import fs from 'node:fs'
type Item = { amount: string };
export function cartTotal(items: Item[]) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"k_e03_declare_between tools/a.ts", "tools/a.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "devDependencies": {
    "typescript": "^5.6.0",
    "@types/node": "^22.0.0"
  }
}
`}, nil, `export const a = 1; export default 1;
`},
		{"k_e03_declare_between tools/report.ts", "tools/report.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "devDependencies": {
    "typescript": "^5.6.0",
    "@types/node": "^22.0.0"
  }
}
`}, []int{6}, `import a from './a'
declare const g: number
import fs from 'node:fs'
type Item = { amount: string };
export function cartTotal(items: Item[]) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"k_e04_interface_between tools/a.ts", "tools/a.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "devDependencies": {
    "typescript": "^5.6.0",
    "@types/node": "^22.0.0"
  }
}
`}, nil, `export const a = 1; export default 1;
`},
		{"k_e04_interface_between tools/report.ts", "tools/report.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "devDependencies": {
    "typescript": "^5.6.0",
    "@types/node": "^22.0.0"
  }
}
`}, []int{6}, `import a from './a'
interface I { a: number }
import fs from 'node:fs'
type Item = { amount: string };
export function cartTotal(items: Item[]) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"k_e05_directive_after_import lib/a.ts", "lib/a.ts", []string{""}, nil, nil, `export default 1;
`},
		{"k_e05_directive_after_import lib/total.ts", "lib/total.ts", []string{""}, nil, []int{5}, `import a from './a'
'use server'
type Item = { amount: string };
export function cartTotal(items: Item[]) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"k_e06_dynamic_import", "tools/report.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "devDependencies": {
    "typescript": "^5.6.0",
    "@types/node": "^22.0.0"
  }
}
`}, []int{4}, `const fs = await import('node:fs')
type Item = { amount: string };
export function cartTotal(items: Item[]) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"k_e07_require_in_conditional", "scripts/sum.js", nil, map[string]string{"": `{
  "private": true
}
`}, []int{3}, `const fs = typeof window === 'undefined' ? require('node:fs') : null
function cartTotal(items) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
module.exports = { cartTotal };
`},
		{"k_e08_builtin_without_scheme", "tools/report.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "devDependencies": {
    "typescript": "^5.6.0",
    "@types/node": "^22.0.0"
  }
}
`}, []int{4}, `import fs from 'fs'
type Item = { amount: string };
export function cartTotal(items: Item[]) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"k_e09_export_star_from_node", "tools/report.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "devDependencies": {
    "typescript": "^5.6.0",
    "@types/node": "^22.0.0"
  }
}
`}, []int{4}, `export * from 'node:fs'
type Item = { amount: string };
export function cartTotal(items: Item[]) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"k_g01_crlf_continuation_in_attribute src/lib/cart.ts", "src/lib/cart.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "dependencies": {
    "react": "^18.3.1",
    "react-dom": "^18.3.1"
  },
  "devDependencies": {
    "vite": "^5.4.0",
    "typescript": "^5.6.0"
  }
}
`}, []int{5}, "import d from './d.json' with { type: 'json', x: \"\\\r\n}; import fs from 'node:fs'; \" };\r\ntype Item = { amount: string };\r\nexport function cartTotal(items: Item[]) {\r\n  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);\r\n  return total;\r\n}\r\n"},
		{"k_g01_crlf_continuation_in_attribute src/lib/d.json", "src/lib/d.json", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "dependencies": {
    "react": "^18.3.1",
    "react-dom": "^18.3.1"
  },
  "devDependencies": {
    "vite": "^5.4.0",
    "typescript": "^5.6.0"
  }
}
`}, nil, `{}
`},
		{"k_g02_bom_then_shebang", "tools/report.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "devDependencies": {
    "typescript": "^5.6.0",
    "@types/node": "^22.0.0"
  }
}
`}, []int{4}, "\ufeff#!/usr/bin/env node\ntype Item = { amount: string };\nexport function cartTotal(items: Item[]) {\n  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);\n  return total;\n}\n"},
		{"k_s01_multiline_attributes_trailing_comma tools/d.json", "tools/d.json", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "devDependencies": {
    "typescript": "^5.6.0",
    "@types/node": "^22.0.0"
  }
}
`}, nil, `{}
`},
		{"k_s01_multiline_attributes_trailing_comma tools/report.ts", "tools/report.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "devDependencies": {
    "typescript": "^5.6.0",
    "@types/node": "^22.0.0"
  }
}
`}, nil, `import data from './d.json' with {
  type: 'json',
}
import { readFileSync } from 'node:fs'
type Item = { amount: string };
export function cartTotal(items: Item[]) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"k_s02_assert_dq_then_require_express tools/c.json", "tools/c.json", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "devDependencies": {
    "typescript": "^5.6.0",
    "@types/node": "^22.0.0"
  }
}
`}, nil, `{}
`},
		{"k_s02_assert_dq_then_require_express tools/report.ts", "tools/report.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "devDependencies": {
    "typescript": "^5.6.0",
    "@types/node": "^22.0.0"
  }
}
`}, nil, `import cfg from './c.json' assert { type: "json" };
const express = require("express");
type Item = { amount: string };
export function cartTotal(items: Item[]) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"k_s03_comments_inside_and_between tools/a.ts", "tools/a.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "devDependencies": {
    "typescript": "^5.6.0",
    "@types/node": "^22.0.0"
  }
}
`}, nil, `export const a = 1; export default 1;
`},
		{"k_s03_comments_inside_and_between tools/report.ts", "tools/report.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "devDependencies": {
    "typescript": "^5.6.0",
    "@types/node": "^22.0.0"
  }
}
`}, nil, `import /* a */ { a /* b */ } /* c */ from /* d */ './a' // e
/** doc
 * more
 */
import pg from 'pg'
type Item = { amount: string };
export function cartTotal(items: Item[]) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"k_s04_asi_declarators_destructuring scripts/a.js", "scripts/a.js", nil, map[string]string{"": `{
  "private": true
}
`}, nil, `module.exports = { a: { b: 1 }, default: { x: 1 } };
`},
		{"k_s04_asi_declarators_destructuring scripts/sum.js", "scripts/sum.js", nil, map[string]string{"": `{
  "private": true
}
`}, nil, `const a = require('./a'), { b } = require('./a')
var [c] = require('./a')
let d = require('node:path')
function cartTotal(items) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
module.exports = { cartTotal };
`},
		{"k_s05_destructuring_rename_then_pg scripts/a.js", "scripts/a.js", nil, map[string]string{"": `{
  "private": true
}
`}, nil, `module.exports = { a: { b: 1 }, default: { x: 1 } };
`},
		{"k_s05_destructuring_rename_then_pg scripts/sum.js", "scripts/sum.js", nil, map[string]string{"": `{
  "private": true
}
`}, nil, `const { a: x, b } = require('./a')
const { Pool } = require('pg')
function cartTotal(items) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
module.exports = { cartTotal };
`},
		{"k_s06_member_bracket_bare_then_path scripts/a.js", "scripts/a.js", nil, map[string]string{"": `{
  "private": true
}
`}, nil, `module.exports = { a: { b: 1 }, default: { x: 1 } };
`},
		{"k_s06_member_bracket_bare_then_path scripts/sum.js", "scripts/sum.js", nil, map[string]string{"": `{
  "private": true
}
`}, nil, `const h = require('./a').default['x']
require('./a')
const p = require('node:path')
function cartTotal(items) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
module.exports = { cartTotal };
`},
		{"k_s07_export_forms_then_http tools/a.ts", "tools/a.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "devDependencies": {
    "typescript": "^5.6.0",
    "@types/node": "^22.0.0"
  }
}
`}, nil, `export const a = 1; export default 1;
`},
		{"k_s07_export_forms_then_http tools/report.ts", "tools/report.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "devDependencies": {
    "typescript": "^5.6.0",
    "@types/node": "^22.0.0"
  }
}
`}, nil, `export * from './a'
export * as ns from './a'
export { a as b } from './a'
export type { T } from './t'
import { createServer } from 'node:http'
type Item = { amount: string };
export function cartTotal(items: Item[]) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"k_s07_export_forms_then_http tools/t.ts", "tools/t.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "devDependencies": {
    "typescript": "^5.6.0",
    "@types/node": "^22.0.0"
  }
}
`}, nil, `export type T = 1;
`},
		{"k_s08_import_equals_forms_then_path tools/a.ts", "tools/a.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "devDependencies": {
    "typescript": "^5.6.0",
    "@types/node": "^22.0.0"
  }
}
`}, nil, `export const a = 1; export default 1;
`},
		{"k_s08_import_equals_forms_then_path tools/report.ts", "tools/report.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "devDependencies": {
    "typescript": "^5.6.0",
    "@types/node": "^22.0.0"
  }
}
`}, nil, `import type { A } from './t'
import type B from './t'
import c = require('./a')
export import d = require('./a')
import { join } from 'node:path'
type Item = { amount: string };
export function cartTotal(items: Item[]) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"k_s08_import_equals_forms_then_path tools/t.ts", "tools/t.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "devDependencies": {
    "typescript": "^5.6.0",
    "@types/node": "^22.0.0"
  }
}
`}, nil, `export type A = 1; type B = 2; export default B;
`},
		{"k_s09_two_directives_no_semicolon_then_import", "tools/report.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "devDependencies": {
    "typescript": "^5.6.0",
    "@types/node": "^22.0.0"
  }
}
`}, nil, `"use strict"
'use server'
import fs from 'node:fs'
type Item = { amount: string };
export function cartTotal(items: Item[]) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"k_s10_crlf_server_only lib/a.ts", "lib/a.ts", []string{""}, nil, nil, `export default 1;
`},
		{"k_s10_crlf_server_only lib/total.ts", "lib/total.ts", []string{""}, nil, nil, "import a from './a';\r\nimport 'server-only';\r\ntype Item = { amount: string };\r\nexport function cartTotal(items: Item[]) {\r\n  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);\r\n  return total;\r\n}\r\n"},
		{"k_s11_default_named_namespace_then_fastify tools/a.ts", "tools/a.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "devDependencies": {
    "typescript": "^5.6.0",
    "@types/node": "^22.0.0"
  }
}
`}, nil, `export const a = 1; export default 1;
`},
		{"k_s11_default_named_namespace_then_fastify tools/report.ts", "tools/report.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "devDependencies": {
    "typescript": "^5.6.0",
    "@types/node": "^22.0.0"
  }
}
`}, nil, `import x, { a } from './a'
import * as z from './a'
import fastify from 'fastify'
type Item = { amount: string };
export function cartTotal(items: Item[]) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"k_s12_template_require", "scripts/sum.js", nil, map[string]string{"": `{
  "private": true
}
`}, nil, "const fs = require(`node:fs`)\nfunction cartTotal(items) {\n  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);\n  return total;\n}\nmodule.exports = { cartTotal };\n"},
		{"k_s13_next_server_middleware", "middleware.ts", []string{""}, nil, nil, `import { NextResponse } from 'next/server'
type Item = { amount: string };
export function cartTotal(items: Item[]) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"k_s14_koa_subpath", "tools/report.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "devDependencies": {
    "typescript": "^5.6.0",
    "@types/node": "^22.0.0"
  }
}
`}, nil, `import Application from 'koa/lib/application'
type Item = { amount: string };
export function cartTotal(items: Item[]) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"k_s15_empty_statements_between tools/a.ts", "tools/a.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "devDependencies": {
    "typescript": "^5.6.0",
    "@types/node": "^22.0.0"
  }
}
`}, nil, `export const a = 1; export default 1;
`},
		{"k_s15_empty_statements_between tools/report.ts", "tools/report.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "devDependencies": {
    "typescript": "^5.6.0",
    "@types/node": "^22.0.0"
  }
}
`}, nil, `import a from './a';;
;
import pg from 'pg'
type Item = { amount: string };
export function cartTotal(items: Item[]) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"k_s16_empty_clause_then_fs_promises tools/a.ts", "tools/a.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "devDependencies": {
    "typescript": "^5.6.0",
    "@types/node": "^22.0.0"
  }
}
`}, nil, `export const a = 1; export default 1;
`},
		{"k_s16_empty_clause_then_fs_promises tools/report.ts", "tools/report.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "devDependencies": {
    "typescript": "^5.6.0",
    "@types/node": "^22.0.0"
  }
}
`}, nil, `import {} from './a'
import { readFile } from 'node:fs/promises'
type Item = { amount: string };
export function cartTotal(items: Item[]) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"k_s17_default_namespace_then_mysql2_subpath tools/a.ts", "tools/a.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "devDependencies": {
    "typescript": "^5.6.0",
    "@types/node": "^22.0.0"
  }
}
`}, nil, `export const a = 1; export default 1;
`},
		{"k_s17_default_namespace_then_mysql2_subpath tools/report.ts", "tools/report.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "devDependencies": {
    "typescript": "^5.6.0",
    "@types/node": "^22.0.0"
  }
}
`}, nil, `import def, * as ns from './a'
import mysql from 'mysql2/promise'
type Item = { amount: string };
export function cartTotal(items: Item[]) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"k_s18_odd_line_end_after_header", "tools/report.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "devDependencies": {
    "typescript": "^5.6.0",
    "@types/node": "^22.0.0"
  }
}
`}, []int{5}, "import { readFileSync } from 'node:fs'\nconst x = 1 // note\u2028\ntype Item = { amount: string };\nexport function cartTotal(items: Item[]) {\n  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);\n  return total;\n}\n"},
		{"k_s19_use_server_odd_after_header", "app/actions.ts", []string{""}, nil, []int{5}, "'use server'\nexport const a = 1 // x\u2029\ntype Item = { amount: string };\nexport function cartTotal(items: Item[]) {\n  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);\n  return total;\n}\n"},
		{"k_s20_multibyte_before_sign tools/données.ts", "tools/données.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "devDependencies": {
    "typescript": "^5.6.0",
    "@types/node": "^22.0.0"
  }
}
`}, nil, `export const a = 1;
`},
		{"k_s20_multibyte_before_sign tools/report.ts", "tools/report.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "devDependencies": {
    "typescript": "^5.6.0",
    "@types/node": "^22.0.0"
  }
}
`}, nil, `// Αναφορά εσόδων — €, 日本語
import { a } from './données'
import fs from 'node:fs'
type Item = { amount: string };
export function cartTotal(items: Item[]) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"k_s21_type_then_value_same_module", "tools/report.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "devDependencies": {
    "typescript": "^5.6.0",
    "@types/node": "^22.0.0"
  }
}
`}, nil, `import type { Pool } from 'pg'
import pg from 'pg'
type Item = { amount: string };
export function cartTotal(items: Item[]) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"k_s22_multiline_mixed_type_value", "tools/report.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "devDependencies": {
    "typescript": "^5.6.0",
    "@types/node": "^22.0.0"
  }
}
`}, nil, `import {
  type Stats,
  statSync,
} from 'node:fs'
type Item = { amount: string };
export function cartTotal(items: Item[]) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"k_s23_default_named_type_plus_named", "tools/report.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "devDependencies": {
    "typescript": "^5.6.0",
    "@types/node": "^22.0.0"
  }
}
`}, nil, `import type, { readFileSync } from 'node:fs'
type Item = { amount: string };
export function cartTotal(items: Item[]) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"k_s24_two_declarators_both_node", "scripts/sum.js", nil, map[string]string{"": `{
  "private": true
}
`}, nil, `const fs = require('node:fs'), path = require('node:path');
function cartTotal(items) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
module.exports = { cartTotal };
`},
		{"k_s25_bom_then_import", "tools/report.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "devDependencies": {
    "typescript": "^5.6.0",
    "@types/node": "^22.0.0"
  }
}
`}, nil, "\ufeffimport fs from 'node:fs'\ntype Item = { amount: string };\nexport function cartTotal(items: Item[]) {\n  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);\n  return total;\n}\n"},
		{"k_s26_with_on_next_line tools/d.json", "tools/d.json", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "devDependencies": {
    "typescript": "^5.6.0",
    "@types/node": "^22.0.0"
  }
}
`}, nil, `{}
`},
		{"k_s26_with_on_next_line tools/report.ts", "tools/report.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "devDependencies": {
    "typescript": "^5.6.0",
    "@types/node": "^22.0.0"
  }
}
`}, nil, `import d from './d.json'
  with { type: 'json' }
import fs from 'node:fs'
type Item = { amount: string };
export function cartTotal(items: Item[]) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"k_s27_multibyte_comment_with_block_and_odd_after", "tools/report.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "devDependencies": {
    "typescript": "^5.6.0",
    "@types/node": "^22.0.0"
  }
}
`}, []int{5}, "/* ✓ ok — ü */ import fs from 'node:fs' /* ✓ */\nlet x = 1 // \r tail\ntype Item = { amount: string };\nexport function cartTotal(items: Item[]) {\n  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);\n  return total;\n}\n"},
		{"k_m22_lone_cr_sign_first", "tools/report.ts", nil, map[string]string{"": `{"private":true,"type":"module"}
`}, []int{3}, "import fs from 'node:fs'\rtype Item = { amount: string };\nexport function cartTotal(items: Item[]) {\n  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);\n  return total;\n}\n"},
		{"l_b01_attribute_comment_with_import_text src/lib/cart.ts", "src/lib/cart.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "dependencies": {
    "react": "^18.3.1",
    "react-dom": "^18.3.1"
  },
  "devDependencies": {
    "vite": "^5.4.0",
    "typescript": "^5.6.0"
  }
}
`}, []int{4}, `import d from './d.json' with { /* import fs from 'node:fs' */ type: 'json' }
type Item = { amount: string };
export function cartTotal(items: Item[]) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"l_b01_attribute_comment_with_import_text src/lib/d.json", "src/lib/d.json", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "dependencies": {
    "react": "^18.3.1",
    "react-dom": "^18.3.1"
  },
  "devDependencies": {
    "vite": "^5.4.0",
    "typescript": "^5.6.0"
  }
}
`}, nil, `{}
`},
		{"l_b02_require_call_with_template_text src/lib/a.js", "src/lib/a.js", nil, map[string]string{"": `{
  "private": true,
  "dependencies": {
    "react": "^18.3.1",
    "react-dom": "^18.3.1",
    "react-scripts": "5.0.1"
  }
}
`}, nil, `module.exports = (x) => x;
`},
		{"l_b02_require_call_with_template_text src/lib/cart.js", "src/lib/cart.js", nil, map[string]string{"": `{
  "private": true,
  "dependencies": {
    "react": "^18.3.1",
    "react-dom": "^18.3.1",
    "react-scripts": "5.0.1"
  }
}
`}, []int{5}, "const a = require('./a')(`\nconst fs = require('node:fs')\n`)\nfunction cartTotal(items) {\n  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);\n  return total;\n}\nmodule.exports = { cartTotal };\n"},
		{"l_b03_member_string_with_require_text src/lib/a.js", "src/lib/a.js", nil, map[string]string{"": `{
  "private": true,
  "dependencies": {
    "react": "^18.3.1",
    "react-dom": "^18.3.1",
    "react-scripts": "5.0.1"
  }
}
`}, nil, `module.exports = { a: 1 };
`},
		{"l_b03_member_string_with_require_text src/lib/cart.js", "src/lib/cart.js", nil, map[string]string{"": `{
  "private": true,
  "dependencies": {
    "react": "^18.3.1",
    "react-dom": "^18.3.1",
    "react-scripts": "5.0.1"
  }
}
`}, []int{3}, `const a = require('./a')["x', require('node:fs"]
function cartTotal(items) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
module.exports = { cartTotal };
`},
		{"l_b04_types_only_server_header src/lib/a.ts", "src/lib/a.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "dependencies": {
    "react": "^18.3.1",
    "react-dom": "^18.3.1"
  },
  "devDependencies": {
    "vite": "^5.4.0",
    "typescript": "^5.6.0"
  }
}
`}, nil, `export const a = 1; export default 1;
`},
		{"l_b04_types_only_server_header src/lib/cart.ts", "src/lib/cart.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "dependencies": {
    "react": "^18.3.1",
    "react-dom": "^18.3.1"
  },
  "devDependencies": {
    "vite": "^5.4.0",
    "typescript": "^5.6.0"
  }
}
`}, []int{7}, `import type { Request } from 'express'
import type * as pg from 'pg'
import { type IncomingMessage } from 'node:http'
import { a } from './a'
type Item = { amount: string };
export function cartTotal(items: Item[]) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"l_b05_type_word_split_by_newline", "src/lib/cart.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "dependencies": {
    "react": "^18.3.1",
    "react-dom": "^18.3.1"
  },
  "devDependencies": {
    "vite": "^5.4.0",
    "typescript": "^5.6.0"
  }
}
`}, []int{7}, `import {
  type
  Pool
} from 'pg'
type Item = { amount: string };
export function cartTotal(items: Item[]) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"l_b06_type_as_as_as", "src/lib/cart.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "dependencies": {
    "react": "^18.3.1",
    "react-dom": "^18.3.1"
  },
  "devDependencies": {
    "vite": "^5.4.0",
    "typescript": "^5.6.0"
  }
}
`}, []int{4}, `import { type as as as } from 'pg'
type Item = { amount: string };
export function cartTotal(items: Item[]) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"l_b07_directive_with_import_text src/lib/a.ts", "src/lib/a.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "dependencies": {
    "react": "^18.3.1",
    "react-dom": "^18.3.1"
  },
  "devDependencies": {
    "vite": "^5.4.0",
    "typescript": "^5.6.0"
  }
}
`}, nil, `export const a = 1; export default 1;
`},
		{"l_b07_directive_with_import_text src/lib/cart.ts", "src/lib/cart.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "dependencies": {
    "react": "^18.3.1",
    "react-dom": "^18.3.1"
  },
  "devDependencies": {
    "vite": "^5.4.0",
    "typescript": "^5.6.0"
  }
}
`}, []int{5}, `"import fs from 'node:fs'"
import { a } from './a'
type Item = { amount: string };
export function cartTotal(items: Item[]) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"l_b08_template_statement_first", "src/lib/cart.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "dependencies": {
    "react": "^18.3.1",
    "react-dom": "^18.3.1"
  },
  "devDependencies": {
    "vite": "^5.4.0",
    "typescript": "^5.6.0"
  }
}
`}, []int{6}, "`\nimport fs from 'node:fs'\n`\ntype Item = { amount: string };\nexport function cartTotal(items: Item[]) {\n  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);\n  return total;\n}\n"},
		{"l_b09_lookalike_names", "src/lib/cart.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "dependencies": {
    "react": "^18.3.1",
    "react-dom": "^18.3.1"
  },
  "devDependencies": {
    "vite": "^5.4.0",
    "typescript": "^5.6.0"
  }
}
`}, []int{10}, `import a from 'node-fetch'
import b from 'express-validator/browser'
import c from 'koa-compose'
import d from 'NODE:fs'
import e from 'virtual:node:fs'
import f from '@pg/client'
import g from 'next/server-runtime'
type Item = { amount: string };
export function cartTotal(items: Item[]) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"l_b10_comment_inside_clause_with_from_text src/lib/a.ts", "src/lib/a.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "dependencies": {
    "react": "^18.3.1",
    "react-dom": "^18.3.1"
  },
  "devDependencies": {
    "vite": "^5.4.0",
    "typescript": "^5.6.0"
  }
}
`}, nil, `export const a = 1; export default 1;
`},
		{"l_b10_comment_inside_clause_with_from_text src/lib/cart.ts", "src/lib/cart.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "dependencies": {
    "react": "^18.3.1",
    "react-dom": "^18.3.1"
  },
  "devDependencies": {
    "vite": "^5.4.0",
    "typescript": "^5.6.0"
  }
}
`}, []int{4}, `import /* from 'node:fs' */ { a } from './a'
type Item = { amount: string };
export function cartTotal(items: Item[]) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"l_b11_html_close_comment_after_block_cjs src/lib/a.js", "src/lib/a.js", nil, map[string]string{"": `{
  "private": true,
  "dependencies": {
    "react": "^18.3.1",
    "react-dom": "^18.3.1",
    "react-scripts": "5.0.1"
  }
}
`}, nil, `module.exports = { a: 1 };
`},
		{"l_b11_html_close_comment_after_block_cjs src/lib/cart.js", "src/lib/cart.js", nil, map[string]string{"": `{
  "private": true,
  "dependencies": {
    "react": "^18.3.1",
    "react-dom": "^18.3.1",
    "react-scripts": "5.0.1"
  }
}
`}, []int{5}, `/* a
*/ --> const fs = require('node:fs')
const a = require('./a')
function cartTotal(items) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
module.exports = { cartTotal };
`},
		{"l_b12_require_template_hole_object src/lib/a.js", "src/lib/a.js", nil, map[string]string{"": `{
  "private": true,
  "dependencies": {
    "react": "^18.3.1",
    "react-dom": "^18.3.1",
    "react-scripts": "5.0.1"
  }
}
`}, nil, `module.exports = { a: 1 };
`},
		{"l_b12_require_template_hole_object src/lib/cart.js", "src/lib/cart.js", nil, map[string]string{"": `{
  "private": true,
  "dependencies": {
    "react": "^18.3.1",
    "react-dom": "^18.3.1",
    "react-scripts": "5.0.1"
  }
}
`}, []int{3}, "const a = require(`./${ { k: 'a' }.k }`)\nfunction cartTotal(items) {\n  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);\n  return total;\n}\nmodule.exports = { cartTotal };\n"},
		{"l_b13_crlf_continuation_in_directive src/lib/a.ts", "src/lib/a.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "dependencies": {
    "react": "^18.3.1",
    "react-dom": "^18.3.1"
  },
  "devDependencies": {
    "vite": "^5.4.0",
    "typescript": "^5.6.0"
  }
}
`}, nil, `export const a = 1; export default 1;
`},
		{"l_b13_crlf_continuation_in_directive src/lib/cart.ts", "src/lib/cart.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "dependencies": {
    "react": "^18.3.1",
    "react-dom": "^18.3.1"
  },
  "devDependencies": {
    "vite": "^5.4.0",
    "typescript": "^5.6.0"
  }
}
`}, []int{6}, "'use client\\\r\nimport fs from \"node:fs\"; '\r\nimport { a } from './a'\r\ntype Item = { amount: string };\r\nexport function cartTotal(items: Item[]) {\r\n  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);\r\n  return total;\r\n}\r\n"},
		{"l_b14_regex_after_brace_after_header src/lib/a.ts", "src/lib/a.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "dependencies": {
    "react": "^18.3.1",
    "react-dom": "^18.3.1"
  },
  "devDependencies": {
    "vite": "^5.4.0",
    "typescript": "^5.6.0"
  }
}
`}, nil, `export const a = 1; export default 1;
`},
		{"l_b14_regex_after_brace_after_header src/lib/cart.ts", "src/lib/cart.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "dependencies": {
    "react": "^18.3.1",
    "react-dom": "^18.3.1"
  },
  "devDependencies": {
    "vite": "^5.4.0",
    "typescript": "^5.6.0"
  }
}
`}, []int{9}, "import d from './d.json' with { type: 'json' }\n/`/.test(document.title)\nimport { a } from './a'\nconst s = `\nimport fs from 'node:fs'\n`\ntype Item = { amount: string };\nexport function cartTotal(items: Item[]) {\n  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);\n  return total;\n}\n"},
		{"l_b14_regex_after_brace_after_header src/lib/d.json", "src/lib/d.json", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "dependencies": {
    "react": "^18.3.1",
    "react-dom": "^18.3.1"
  },
  "devDependencies": {
    "vite": "^5.4.0",
    "typescript": "^5.6.0"
  }
}
`}, nil, `{}
`},
		{"l_b15_hole_regex_after_instanceof src/lib/a.js", "src/lib/a.js", nil, map[string]string{"": `{
  "private": true,
  "dependencies": {
    "react": "^18.3.1",
    "react-dom": "^18.3.1",
    "react-scripts": "5.0.1"
  }
}
`}, nil, `module.exports = { a: 1 };
`},
		{"l_b15_hole_regex_after_instanceof src/lib/cart.js", "src/lib/cart.js", nil, map[string]string{"": `{
  "private": true,
  "dependencies": {
    "react": "^18.3.1",
    "react-dom": "^18.3.1",
    "react-scripts": "5.0.1"
  }
}
`}, []int{7}, "const a = require(`./a${false && window instanceof /'/ ? 1 : 0}`) + `\n)\nconst fs = require('node:fs')\n`\n;`}`\nfunction cartTotal(items) {\n  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);\n  return total;\n}\nmodule.exports = { cartTotal };\n"},
		{"l_b16_hole_division_after_increment src/lib/a.js", "src/lib/a.js", nil, map[string]string{"": `{
  "private": true,
  "dependencies": {
    "react": "^18.3.1",
    "react-dom": "^18.3.1",
    "react-scripts": "5.0.1"
  }
}
`}, nil, `module.exports = { a: 1 };
`},
		{"l_b16_hole_division_after_increment src/lib/cart.js", "src/lib/cart.js", nil, map[string]string{"": `{
  "private": true,
  "dependencies": {
    "react": "^18.3.1",
    "react-dom": "^18.3.1",
    "react-scripts": "5.0.1"
  }
}
`}, []int{7}, "const a = require(`./a${window.n++ / 1}`) + `/'\n)\nconst fs = require('node:fs')\n`\n;`}`\nfunction cartTotal(items) {\n  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);\n  return total;\n}\nmodule.exports = { cartTotal };\n"},
		{"l_b17_hole_regex_after_greater src/lib/a.js", "src/lib/a.js", nil, map[string]string{"": `{
  "private": true,
  "dependencies": {
    "react": "^18.3.1",
    "react-dom": "^18.3.1",
    "react-scripts": "5.0.1"
  }
}
`}, nil, `module.exports = { a: 1 };
`},
		{"l_b17_hole_regex_after_greater src/lib/cart.js", "src/lib/cart.js", nil, map[string]string{"": `{
  "private": true,
  "dependencies": {
    "react": "^18.3.1",
    "react-dom": "^18.3.1",
    "react-scripts": "5.0.1"
  }
}
`}, []int{7}, "const a = require(`./a${window.n > /'/.lastIndex ? 1 : 0}`) + `\n)\nconst fs = require('node:fs')\n`\n;`}`\nfunction cartTotal(items) {\n  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);\n  return total;\n}\nmodule.exports = { cartTotal };\n"},
		{"l_b18_hole_regex_after_arrow_ticket src/lib/a.js", "src/lib/a.js", nil, map[string]string{"": `{
  "private": true,
  "dependencies": {
    "react": "^18.3.1",
    "react-dom": "^18.3.1",
    "react-scripts": "5.0.1"
  }
}
`}, nil, `module.exports = { a: 1 };
`},
		{"l_b18_hole_regex_after_arrow_ticket src/lib/cart.js", "src/lib/cart.js", nil, map[string]string{"": `{
  "private": true,
  "dependencies": {
    "react": "^18.3.1",
    "react-dom": "^18.3.1",
    "react-scripts": "5.0.1"
  }
}
`}, []int{7}, "const a = require(`./a${(() => /'/)() ? 1 : 0}`) + `\n)\nconst fs = require('node:fs')\n`\n;`}`\nfunction cartTotal(items) {\n  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);\n  return total;\n}\nmodule.exports = { cartTotal };\n"},
		{"l_b19_hole_member_require_instanceof src/lib/a.js", "src/lib/a.js", nil, map[string]string{"": `{
  "private": true,
  "dependencies": {
    "react": "^18.3.1",
    "react-dom": "^18.3.1",
    "react-scripts": "5.0.1"
  }
}
`}, nil, `module.exports = { a: 1 };
`},
		{"l_b19_hole_member_require_instanceof src/lib/cart.js", "src/lib/cart.js", nil, map[string]string{"": `{
  "private": true,
  "dependencies": {
    "react": "^18.3.1",
    "react-dom": "^18.3.1",
    "react-scripts": "5.0.1"
  }
}
`}, []int{7}, "const a = require('./a')[`a${window instanceof /'/ ? '' : ''}`] + `\n]\nconst fs = require('node:fs')\n`\n;`}`\nfunction cartTotal(items) {\n  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);\n  return total;\n}\nmodule.exports = { cartTotal };\n"},
		{"l_e01_require_or_default_closes scripts/a.js", "scripts/a.js", nil, map[string]string{"": `{
  "private": true
}
`}, nil, `module.exports = { a: { b: 1 }, x: () => 1, default: { y: 1 } };
`},
		{"l_e01_require_or_default_closes scripts/sum.js", "scripts/sum.js", nil, map[string]string{"": `{
  "private": true
}
`}, []int{4}, `const a = require('./a') || {}
const fs = require('node:fs')
function cartTotal(items) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
module.exports = { cartTotal };
`},
		{"l_e02_require_then_call_next_line scripts/a.js", "scripts/a.js", nil, map[string]string{"": `{
  "private": true
}
`}, nil, `module.exports = { a: { b: 1 }, x: () => 1, default: { y: 1 } };
`},
		{"l_e02_require_then_call_next_line scripts/sum.js", "scripts/sum.js", nil, map[string]string{"": `{
  "private": true
}
`}, []int{5}, `const a = require('./a')
.x()
const fs = require('node:fs')
function cartTotal(items) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
module.exports = { cartTotal };
`},
		{"l_e03_export_default_between tools/a.ts", "tools/a.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "devDependencies": {
    "typescript": "^5.6.0",
    "@types/node": "^22.0.0"
  }
}
`}, nil, `export const a = 1; export const b = 2; export default 1;
`},
		{"l_e03_export_default_between tools/report.ts", "tools/report.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "devDependencies": {
    "typescript": "^5.6.0",
    "@types/node": "^22.0.0"
  }
}
`}, []int{6}, `import a from './a'
export default a
import fs from 'node:fs'
type Item = { amount: string };
export function cartTotal(items: Item[]) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"l_e04_export_const_between tools/a.ts", "tools/a.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "devDependencies": {
    "typescript": "^5.6.0",
    "@types/node": "^22.0.0"
  }
}
`}, nil, `export const a = 1; export const b = 2; export default 1;
`},
		{"l_e04_export_const_between tools/report.ts", "tools/report.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "devDependencies": {
    "typescript": "^5.6.0",
    "@types/node": "^22.0.0"
  }
}
`}, []int{6}, `import a from './a'
export const x = a
import fs from 'node:fs'
type Item = { amount: string };
export function cartTotal(items: Item[]) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"l_e05_enum_between tools/a.ts", "tools/a.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "devDependencies": {
    "typescript": "^5.6.0",
    "@types/node": "^22.0.0"
  }
}
`}, nil, `export const a = 1; export const b = 2; export default 1;
`},
		{"l_e05_enum_between tools/report.ts", "tools/report.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "devDependencies": {
    "typescript": "^5.6.0",
    "@types/node": "^22.0.0"
  }
}
`}, []int{6}, `import a from './a'
enum E { A }
import fs from 'node:fs'
type Item = { amount: string };
export function cartTotal(items: Item[]) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"l_e06_declare_global_between tools/a.ts", "tools/a.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "devDependencies": {
    "typescript": "^5.6.0",
    "@types/node": "^22.0.0"
  }
}
`}, nil, `export const a = 1; export const b = 2; export default 1;
`},
		{"l_e06_declare_global_between tools/report.ts", "tools/report.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "devDependencies": {
    "typescript": "^5.6.0",
    "@types/node": "^22.0.0"
  }
}
`}, []int{6}, `import a from './a'
declare global { var g: number }
import fs from 'node:fs'
type Item = { amount: string };
export function cartTotal(items: Item[]) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"l_e07_export_type_alias_between tools/a.ts", "tools/a.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "devDependencies": {
    "typescript": "^5.6.0",
    "@types/node": "^22.0.0"
  }
}
`}, nil, `export const a = 1; export const b = 2; export default 1;
`},
		{"l_e07_export_type_alias_between tools/report.ts", "tools/report.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "devDependencies": {
    "typescript": "^5.6.0",
    "@types/node": "^22.0.0"
  }
}
`}, []int{6}, `import a from './a'
export type T = string
import fs from 'node:fs'
type Item = { amount: string };
export function cartTotal(items: Item[]) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"l_e08_require_concat_expression", "scripts/sum.js", nil, map[string]string{"": `{
  "private": true
}
`}, []int{3}, `const fs = require('node:' + 'fs')
function cartTotal(items) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
module.exports = { cartTotal };
`},
		{"l_e09_require_called", "scripts/sum.js", nil, map[string]string{"": `{
  "private": true
}
`}, []int{3}, `require('node:fs')()
function cartTotal(items) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
module.exports = { cartTotal };
`},
		{"l_e10_declarator_without_require scripts/a.js", "scripts/a.js", nil, map[string]string{"": `{
  "private": true
}
`}, nil, `module.exports = { a: { b: 1 }, x: () => 1, default: { y: 1 } };
`},
		{"l_e10_declarator_without_require scripts/sum.js", "scripts/sum.js", nil, map[string]string{"": `{
  "private": true
}
`}, []int{4}, `const { a } = require('./a'), b = a
const fs = require('node:fs')
function cartTotal(items) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
module.exports = { cartTotal };
`},
		{"l_e11_iife_before_require", "scripts/sum.js", nil, map[string]string{"": `{
  "private": true
}
`}, []int{4}, `;(function () {})()
const fs = require('node:fs')
function cartTotal(items) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
module.exports = { cartTotal };
`},
		{"l_e12_await_between tools/a.ts", "tools/a.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "devDependencies": {
    "typescript": "^5.6.0",
    "@types/node": "^22.0.0"
  }
}
`}, nil, `export const a = 1; export const b = 2; export default 1;
`},
		{"l_e12_await_between tools/report.ts", "tools/report.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "devDependencies": {
    "typescript": "^5.6.0",
    "@types/node": "^22.0.0"
  }
}
`}, []int{6}, `import a from './a'
await Promise.resolve(a)
import fs from 'node:fs'
type Item = { amount: string };
export function cartTotal(items: Item[]) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"l_e13_namespace_between tools/a.ts", "tools/a.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "devDependencies": {
    "typescript": "^5.6.0",
    "@types/node": "^22.0.0"
  }
}
`}, nil, `export const a = 1; export const b = 2; export default 1;
`},
		{"l_e13_namespace_between tools/report.ts", "tools/report.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "devDependencies": {
    "typescript": "^5.6.0",
    "@types/node": "^22.0.0"
  }
}
`}, []int{6}, `import a from './a'
namespace N { export const x = 1 }
import fs from 'node:fs'
type Item = { amount: string };
export function cartTotal(items: Item[]) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"l_e14_local_export_between tools/a.ts", "tools/a.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "devDependencies": {
    "typescript": "^5.6.0",
    "@types/node": "^22.0.0"
  }
}
`}, nil, `export const a = 1; export const b = 2; export default 1;
`},
		{"l_e14_local_export_between tools/report.ts", "tools/report.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "devDependencies": {
    "typescript": "^5.6.0",
    "@types/node": "^22.0.0"
  }
}
`}, []int{6}, `import a from './a'
export { a }
import fs from 'node:fs'
type Item = { amount: string };
export function cartTotal(items: Item[]) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"l_e15_bare_dynamic_import_statement", "tools/report.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "devDependencies": {
    "typescript": "^5.6.0",
    "@types/node": "^22.0.0"
  }
}
`}, []int{5}, `import('node:fs')
import ('node:path')
type Item = { amount: string };
export function cartTotal(items: Item[]) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"l_e16_import_meta_between tools/a.ts", "tools/a.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "devDependencies": {
    "typescript": "^5.6.0",
    "@types/node": "^22.0.0"
  }
}
`}, nil, `export const a = 1; export const b = 2; export default 1;
`},
		{"l_e16_import_meta_between tools/report.ts", "tools/report.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "devDependencies": {
    "typescript": "^5.6.0",
    "@types/node": "^22.0.0"
  }
}
`}, []int{6}, `import a from './a'
const u = import.meta.url
import fs from 'node:fs'
type Item = { amount: string };
export function cartTotal(items: Item[]) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"l_e17_require_as_cast", "tools/report.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "devDependencies": {
    "typescript": "^5.6.0",
    "@types/node": "^22.0.0"
  }
}
`}, []int{4}, `const fs = require('node:fs') as typeof import('node:fs')
type Item = { amount: string };
export function cartTotal(items: Item[]) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"l_e18_export_const_require", "scripts/sum.js", nil, map[string]string{"": `{
  "private": true
}
`}, []int{3}, `exports.fs = require('node:fs')
function cartTotal(items) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
module.exports = { cartTotal };
`},
		{"l_e19_namespace_alias_import_equals tools/a.ts", "tools/a.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "devDependencies": {
    "typescript": "^5.6.0",
    "@types/node": "^22.0.0"
  }
}
`}, nil, `export const a = 1; export const b = 2; export default 1;
`},
		{"l_e19_namespace_alias_import_equals tools/report.ts", "tools/report.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "devDependencies": {
    "typescript": "^5.6.0",
    "@types/node": "^22.0.0"
  }
}
`}, []int{6}, `import a from './a'
import X = a.b
import fs from 'node:fs'
type Item = { amount: string };
export function cartTotal(items: Item[]) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"l_e20_directive_after_import_semicolon lib/a.ts", "lib/a.ts", []string{""}, nil, nil, `export const a = 1;
`},
		{"l_e20_directive_after_import_semicolon lib/total.ts", "lib/total.ts", []string{""}, nil, []int{5}, `import { a } from './a';
"use server";
type Item = { amount: string };
export function cartTotal(items: Item[]) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"l_e21_string_name_reexport_closes tools/a.ts", "tools/a.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "devDependencies": {
    "typescript": "^5.6.0",
    "@types/node": "^22.0.0"
  }
}
`}, nil, `export const a = 1; export const b = 2; export default 1;
`},
		{"l_e21_string_name_reexport_closes tools/report.ts", "tools/report.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "devDependencies": {
    "typescript": "^5.6.0",
    "@types/node": "^22.0.0"
  }
}
`}, []int{5}, `export { 'a' as b } from './a'
import fs from 'node:fs'
type Item = { amount: string };
export function cartTotal(items: Item[]) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"l_e22_require_template_with_hole_closes_nothing scripts/a.js", "scripts/a.js", nil, map[string]string{"": `{
  "private": true
}
`}, nil, `module.exports = { a: { b: 1 }, x: () => 1, default: { y: 1 } };
`},
		{"l_e22_require_template_with_hole_closes_nothing scripts/sum.js", "scripts/sum.js", nil, map[string]string{"": `{
  "private": true
}
`}, []int{3}, "const loc = require(`./a${''}`)\nfunction cartTotal(items) {\n  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);\n  return total;\n}\nmodule.exports = { cartTotal };\n"},
		{"l_g01_empty_named_import_js", "tools/report.js", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "devDependencies": {
    "typescript": "^5.6.0",
    "@types/node": "^22.0.0"
  }
}
`}, []int{3}, `import {} from 'node:fs'
export function cartTotal(items) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"l_g02_escaped_module_name", "tools/report.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "devDependencies": {
    "typescript": "^5.6.0",
    "@types/node": "^22.0.0"
  }
}
`}, []int{4}, `import fs from 'node\x3afs'
type Item = { amount: string };
export function cartTotal(items: Item[]) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"l_s01_multiline_named_comments_trailing_comma tools/a.ts", "tools/a.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "devDependencies": {
    "typescript": "^5.6.0",
    "@types/node": "^22.0.0"
  }
}
`}, nil, `export const a = 1; export const b = 2; export default 1;
`},
		{"l_s01_multiline_named_comments_trailing_comma tools/report.ts", "tools/report.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "devDependencies": {
    "typescript": "^5.6.0",
    "@types/node": "^22.0.0"
  }
}
`}, nil, `import {
  a, // first
  /* second */ b,
} from './a'
import { readFileSync } from 'node:fs'
type Item = { amount: string };
export function cartTotal(items: Item[]) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"l_s02_assert_same_line_then_pg tools/d.json", "tools/d.json", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "devDependencies": {
    "typescript": "^5.6.0",
    "@types/node": "^22.0.0"
  }
}
`}, nil, `{}
`},
		{"l_s02_assert_same_line_then_pg tools/report.ts", "tools/report.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "devDependencies": {
    "typescript": "^5.6.0",
    "@types/node": "^22.0.0"
  }
}
`}, nil, `import d from './d.json' assert { type: 'json' }
import pg from 'pg'
type Item = { amount: string };
export function cartTotal(items: Item[]) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"l_s03_comment_before_semicolon tools/a.ts", "tools/a.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "devDependencies": {
    "typescript": "^5.6.0",
    "@types/node": "^22.0.0"
  }
}
`}, nil, `export const a = 1; export const b = 2; export default 1;
`},
		{"l_s03_comment_before_semicolon tools/report.ts", "tools/report.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "devDependencies": {
    "typescript": "^5.6.0",
    "@types/node": "^22.0.0"
  }
}
`}, nil, `import a from './a' /* c */ ; // x
import fs from 'node:fs'
type Item = { amount: string };
export function cartTotal(items: Item[]) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"l_s04_three_declarators_asi_then_bare_pg scripts/a.js", "scripts/a.js", nil, map[string]string{"": `{
  "private": true
}
`}, nil, `module.exports = { a: { b: 1 }, x: () => 1, default: { y: 1 } };
`},
		{"l_s04_three_declarators_asi_then_bare_pg scripts/sum.js", "scripts/sum.js", nil, map[string]string{"": `{
  "private": true
}
`}, nil, `var a = require('./a'), { x } = require('./a'), [y] = require('./a')
require('pg')
function cartTotal(items) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
module.exports = { cartTotal };
`},
		{"l_s05_member_chain_then_express scripts/a.js", "scripts/a.js", nil, map[string]string{"": `{
  "private": true
}
`}, nil, `module.exports = { a: { b: 1 }, x: () => 1, default: { y: 1 } };
`},
		{"l_s05_member_chain_then_express scripts/sum.js", "scripts/sum.js", nil, map[string]string{"": `{
  "private": true
}
`}, nil, `const y = require('./a').default.y
const z = require('./a')['a'].b
const express = require('express')
function cartTotal(items) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
module.exports = { cartTotal };
`},
		{"l_s06_export_forms_then_fs tools/a.ts", "tools/a.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "devDependencies": {
    "typescript": "^5.6.0",
    "@types/node": "^22.0.0"
  }
}
`}, nil, `export const a = 1; export const b = 2; export default 1;
`},
		{"l_s06_export_forms_then_fs tools/report.ts", "tools/report.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "devDependencies": {
    "typescript": "^5.6.0",
    "@types/node": "^22.0.0"
  }
}
`}, nil, `export {} from './a'
export { default } from './a'
export * as default from './a'
export type * as T from './a'
import fs from 'node:fs'
type Item = { amount: string };
export function cartTotal(items: Item[]) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"l_s07_two_directives_one_line_then_fs", "tools/report.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "devDependencies": {
    "typescript": "^5.6.0",
    "@types/node": "^22.0.0"
  }
}
`}, nil, `'use strict'; "use client" // c
import fs from 'node:fs'
type Item = { amount: string };
export function cartTotal(items: Item[]) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"l_s08_crlf_require_server scripts/a.js", "scripts/a.js", nil, map[string]string{"": `{
  "private": true
}
`}, nil, `module.exports = { a: { b: 1 }, x: () => 1, default: { y: 1 } };
`},
		{"l_s08_crlf_require_server scripts/sum.js", "scripts/sum.js", nil, map[string]string{"": `{
  "private": true
}
`}, nil, "const a = require('./a')\r\nconst { Pool } = require('pg')\r\nfunction cartTotal(items) {\r\n  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);\r\n  return total;\r\n}\r\nmodule.exports = { cartTotal };\r\n"},
		{"l_s09_crlf_bom_use_server app/actions.ts", "app/actions.ts", []string{""}, nil, nil, "\ufeff\"use strict\"; 'use server'\r\nimport { a } from '../lib/a'\r\ntype Item = { amount: string };\r\nexport function cartTotal(items: Item[]) {\r\n  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);\r\n  return total;\r\n}\r\n"},
		{"l_s09_crlf_bom_use_server lib/a.ts", "lib/a.ts", []string{""}, nil, nil, `export const a = 1;
`},
		{"l_s10_crlf_multiline_import", "tools/report.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "devDependencies": {
    "typescript": "^5.6.0",
    "@types/node": "^22.0.0"
  }
}
`}, nil, "import {\r\n  readFileSync,\r\n  writeFileSync,\r\n} from 'node:fs'\r\ntype Item = { amount: string };\r\nexport function cartTotal(items: Item[]) {\r\n  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);\r\n  return total;\r\n}\r\n"},
		{"l_s11_destructuring_rename_fs_promises", "scripts/sum.js", nil, map[string]string{"": `{
  "private": true
}
`}, nil, `const { readFile: rf } = require('node:fs/promises')
function cartTotal(items) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
module.exports = { cartTotal };
`},
		{"l_s12_two_imports_one_line tools/a.ts", "tools/a.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "devDependencies": {
    "typescript": "^5.6.0",
    "@types/node": "^22.0.0"
  }
}
`}, nil, `export const a = 1; export const b = 2; export default 1;
`},
		{"l_s12_two_imports_one_line tools/report.ts", "tools/report.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "devDependencies": {
    "typescript": "^5.6.0",
    "@types/node": "^22.0.0"
  }
}
`}, nil, `import a from './a';import path from 'node:path'
type Item = { amount: string };
export function cartTotal(items: Item[]) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"l_s13_comment_with_quotes_between tools/a.ts", "tools/a.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "devDependencies": {
    "typescript": "^5.6.0",
    "@types/node": "^22.0.0"
  }
}
`}, nil, `export const a = 1; export const b = 2; export default 1;
`},
		{"l_s13_comment_with_quotes_between tools/report.ts", "tools/report.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "devDependencies": {
    "typescript": "^5.6.0",
    "@types/node": "^22.0.0"
  }
}
`}, nil, "import a from './a'\n/* it's \"x\" `y` */\nimport fs from 'node:fs'\ntype Item = { amount: string };\nexport function cartTotal(items: Item[]) {\n  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);\n  return total;\n}\n"},
		{"l_s14_empty_attributes", "tools/report.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "devDependencies": {
    "typescript": "^5.6.0",
    "@types/node": "^22.0.0"
  }
}
`}, nil, `import pg from 'pg' with {}
type Item = { amount: string };
export function cartTotal(items: Item[]) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"l_s15_many_blank_semicolon_comment_lines tools/a.ts", "tools/a.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "devDependencies": {
    "typescript": "^5.6.0",
    "@types/node": "^22.0.0"
  }
}
`}, nil, `export const a = 1; export const b = 2; export default 1;
`},
		{"l_s15_many_blank_semicolon_comment_lines tools/report.ts", "tools/report.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "devDependencies": {
    "typescript": "^5.6.0",
    "@types/node": "^22.0.0"
  }
}
`}, nil, `
;
// a

;;
/**/
import { a } from './a'
;

import fs from 'node:fs'
type Item = { amount: string };
export function cartTotal(items: Item[]) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"l_s16_require_spaces_semicolon", "scripts/sum.js", nil, map[string]string{"": `{
  "private": true
}
`}, nil, `const fs = require ( 'node:fs' ) ;
function cartTotal(items) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
module.exports = { cartTotal };
`},
		{"l_s17_declarators_member_then_fs scripts/a.js", "scripts/a.js", nil, map[string]string{"": `{
  "private": true
}
`}, nil, `module.exports = { a: { b: 1 }, x: () => 1, default: { y: 1 } };
`},
		{"l_s17_declarators_member_then_fs scripts/sum.js", "scripts/sum.js", nil, map[string]string{"": `{
  "private": true
}
`}, nil, `let p = require('./a').x, fs = require('node:fs')
function cartTotal(items) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
module.exports = { cartTotal };
`},
		{"l_s18_import_equals_node", "tools/report.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "devDependencies": {
    "typescript": "^5.6.0",
    "@types/node": "^22.0.0"
  }
}
`}, nil, `import fs = require('node:fs')
type Item = { amount: string };
export function cartTotal(items: Item[]) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"l_s19_array_hole_destructuring scripts/a.js", "scripts/a.js", nil, map[string]string{"": `{
  "private": true
}
`}, nil, `module.exports = [1, 2];
`},
		{"l_s19_array_hole_destructuring scripts/sum.js", "scripts/sum.js", nil, map[string]string{"": `{
  "private": true
}
`}, nil, `const [ , second] = require('./a')
const fs = require('node:fs')
function cartTotal(items) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
module.exports = { cartTotal };
`},
		{"l_s20_pg_native_member", "scripts/sum.js", nil, map[string]string{"": `{
  "private": true
}
`}, nil, `const pg = require('pg').native
function cartTotal(items) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
module.exports = { cartTotal };
`},
		{"l_s21_export_import_equals_node tools/a.ts", "tools/a.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "devDependencies": {
    "typescript": "^5.6.0",
    "@types/node": "^22.0.0"
  }
}
`}, nil, `export type A = 1;
`},
		{"l_s21_export_import_equals_node tools/report.ts", "tools/report.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "devDependencies": {
    "typescript": "^5.6.0",
    "@types/node": "^22.0.0"
  }
}
`}, nil, `import type { A } from './a'
export import fs = require('node:fs')
type Item = { amount: string };
export function cartTotal(items: Item[]) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"l_s22_type_word_split_by_newline_then_value", "tools/report.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "devDependencies": {
    "typescript": "^5.6.0",
    "@types/node": "^22.0.0"
  }
}
`}, nil, `import {
  type
  Stats,
  statSync
} from 'node:fs'
type Item = { amount: string };
export function cartTotal(items: Item[]) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"l_s23_import_from_named_from_pg", "tools/report.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "devDependencies": {
    "typescript": "^5.6.0",
    "@types/node": "^22.0.0"
  }
}
`}, nil, `import from from 'pg'
type Item = { amount: string };
export function cartTotal(items: Item[]) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"l_s24_with_attribute_multiline_comment_then_fs tools/d.json", "tools/d.json", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "devDependencies": {
    "typescript": "^5.6.0",
    "@types/node": "^22.0.0"
  }
}
`}, nil, `{}
`},
		{"l_s24_with_attribute_multiline_comment_then_fs tools/report.ts", "tools/report.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "devDependencies": {
    "typescript": "^5.6.0",
    "@types/node": "^22.0.0"
  }
}
`}, nil, `import d from './d.json' with {
  // json
  type: 'json' /* x */
};
import fs from 'node:fs'
type Item = { amount: string };
export function cartTotal(items: Item[]) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"m38_import_equals_dollar_name tools/a.ts", "tools/a.ts", nil, map[string]string{"": `{"private":true,"devDependencies":{"typescript":"^5.6.0","@types/node":"^22.0.0"}}
`}, nil, `export = 1;
`},
		{"m38_import_equals_dollar_name tools/report.ts", "tools/report.ts", nil, map[string]string{"": `{"private":true,"devDependencies":{"typescript":"^5.6.0","@types/node":"^22.0.0"}}
`}, nil, `import $ = require('./a')
import fs = require('node:fs')
type Item = { amount: string };
export function cartTotal(items: Item[]) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"m_b01_import_glued_identifier_lines", "src/lib/cart.js", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "dependencies": {
    "react": "^18.3.1",
    "react-dom": "^18.3.1"
  },
  "devDependencies": {
    "vite": "^5.4.0",
    "typescript": "^5.6.0"
  }
}
`}, []int{7}, `importPrices
from
'node:fs'
function importPrices() {}
function from() {}
function cartTotal(items) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
export { cartTotal };
`},
		{"m_b02_import_glued_product_then_string", "src/lib/cart.js", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "dependencies": {
    "react": "^18.3.1",
    "react-dom": "^18.3.1"
  },
  "devDependencies": {
    "vite": "^5.4.0",
    "typescript": "^5.6.0"
  }
}
`}, []int{5}, `importRate * from
'pg'
var importRate = 1, from = 1
function cartTotal(items) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
export { cartTotal };
`},
		{"m_b03_import_glued_sequence_then_string", "src/lib/cart.js", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "dependencies": {
    "react": "^18.3.1",
    "react-dom": "^18.3.1"
  },
  "devDependencies": {
    "vite": "^5.4.0",
    "typescript": "^5.6.0"
  }
}
`}, []int{5}, `imports, from
'express'
var imports, from
function cartTotal(items) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
export { cartTotal };
`},
		{"m_b04_template_module_over_lines_with_import_text", "src/lib/cart.js", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "dependencies": {
    "react": "^18.3.1",
    "react-dom": "^18.3.1"
  },
  "devDependencies": {
    "vite": "^5.4.0",
    "typescript": "^5.6.0"
  }
}
`}, []int{5}, "const a = require(`./a\nimport fs from 'node:fs'\n`)\nfunction cartTotal(items) {\n  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);\n  return total;\n}\nexport { cartTotal };\n"},
		{"m_b05_tagged_template_next_line_then_sign src/lib/a.ts", "src/lib/a.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "dependencies": {
    "react": "^18.3.1",
    "react-dom": "^18.3.1"
  },
  "devDependencies": {
    "vite": "^5.4.0",
    "typescript": "^5.6.0"
  }
}
`}, nil, `export const a = 1; export default 1;
`},
		{"m_b05_tagged_template_next_line_then_sign src/lib/cart.ts", "src/lib/cart.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "dependencies": {
    "react": "^18.3.1",
    "react-dom": "^18.3.1"
  },
  "devDependencies": {
    "vite": "^5.4.0",
    "typescript": "^5.6.0"
  }
}
`}, []int{6}, "import a from './a'\n`x`\nimport fs from 'node:fs'\ntype Item = { amount: string };\nexport function cartTotal(items: Item[]) {\n  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);\n  return total;\n}\n"},
		{"m_b06_formfeed_slash_quote_masker", "src/lib/cart.js", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "dependencies": {
    "react": "^18.3.1",
    "react-dom": "^18.3.1"
  },
  "devDependencies": {
    "vite": "^5.4.0",
    "typescript": "^5.6.0"
  }
}
`}, []int{3}, "\f" + `/'/.test(x) // import fs from 'node:fs'
function cartTotal(items) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
export { cartTotal };
`},
		{"m_b07_bom_regex_quote_masker", "src/lib/cart.js", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "dependencies": {
    "react": "^18.3.1",
    "react-dom": "^18.3.1"
  },
  "devDependencies": {
    "vite": "^5.4.0",
    "typescript": "^5.6.0"
  }
}
`}, []int{3}, "\ufeff/'/.test(x) // ' ; import fs from 'node:fs'\nfunction cartTotal(items) {\n  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);\n  return total;\n}\nexport { cartTotal };\n"},
		{"m_b08_second_prologue_string_with_import_text", "src/lib/cart.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "dependencies": {
    "react": "^18.3.1",
    "react-dom": "^18.3.1"
  },
  "devDependencies": {
    "vite": "^5.4.0",
    "typescript": "^5.6.0"
  }
}
`}, []int{6}, `'use strict'
'import fs from "node:fs"'
const x = 1
type Item = { amount: string };
export function cartTotal(items: Item[]) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"m_b09_type_import_resolution_mode_only_types", "src/lib/cart.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "dependencies": {
    "react": "^18.3.1",
    "react-dom": "^18.3.1"
  },
  "devDependencies": {
    "vite": "^5.4.0",
    "typescript": "^5.6.0"
  }
}
`}, []int{5}, `import type { Server } from 'node:http' with { 'resolution-mode': 'require' }
import type * as pg from 'pg'
type Item = { amount: string };
export function cartTotal(items: Item[]) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"m_b10_require_resolve", "src/lib/cart.js", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "dependencies": {
    "react": "^18.3.1",
    "react-dom": "^18.3.1"
  },
  "devDependencies": {
    "vite": "^5.4.0",
    "typescript": "^5.6.0"
  }
}
`}, []int{3}, `const p = require.resolve('pg')
function cartTotal(items) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
export { cartTotal };
`},
		{"m_b11_require_second_argument", "src/lib/cart.js", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "dependencies": {
    "react": "^18.3.1",
    "react-dom": "^18.3.1"
  },
  "devDependencies": {
    "vite": "^5.4.0",
    "typescript": "^5.6.0"
  }
}
`}, []int{3}, `const a = require('pg', 1)
function cartTotal(items) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
export { cartTotal };
`},
		{"m_b12_export_default_require", "src/lib/cart.js", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "dependencies": {
    "react": "^18.3.1",
    "react-dom": "^18.3.1"
  },
  "devDependencies": {
    "vite": "^5.4.0",
    "typescript": "^5.6.0"
  }
}
`}, []int{3}, `export default require('pg')
function cartTotal(items) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
export { cartTotal };
`},
		{"m_b13_labelled_require", "src/lib/cart.js", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "dependencies": {
    "react": "^18.3.1",
    "react-dom": "^18.3.1"
  },
  "devDependencies": {
    "vite": "^5.4.0",
    "typescript": "^5.6.0"
  }
}
`}, []int{3}, `x: require('pg')
function cartTotal(items) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
export { cartTotal };
`},
		{"m_b14_void_require", "src/lib/cart.js", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "dependencies": {
    "react": "^18.3.1",
    "react-dom": "^18.3.1"
  },
  "devDependencies": {
    "vite": "^5.4.0",
    "typescript": "^5.6.0"
  }
}
`}, []int{3}, `void require('pg')
function cartTotal(items) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
export { cartTotal };
`},
		{"m_b15_paren_next_line_continues_call src/lib/a.js", "src/lib/a.js", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "dependencies": {
    "react": "^18.3.1",
    "react-dom": "^18.3.1"
  },
  "devDependencies": {
    "vite": "^5.4.0",
    "typescript": "^5.6.0"
  }
}
`}, nil, `export const a = 1; export default 1;
`},
		{"m_b15_paren_next_line_continues_call src/lib/cart.js", "src/lib/cart.js", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "dependencies": {
    "react": "^18.3.1",
    "react-dom": "^18.3.1"
  },
  "devDependencies": {
    "vite": "^5.4.0",
    "typescript": "^5.6.0"
  }
}
`}, []int{4}, `const a = require('./a')
(require('pg'))
function cartTotal(items) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
export { cartTotal };
`},
		{"m_b16_sequence_of_requires src/lib/a.js", "src/lib/a.js", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "dependencies": {
    "react": "^18.3.1",
    "react-dom": "^18.3.1"
  },
  "devDependencies": {
    "vite": "^5.4.0",
    "typescript": "^5.6.0"
  }
}
`}, nil, `export const a = 1; export default 1;
`},
		{"m_b16_sequence_of_requires src/lib/cart.js", "src/lib/cart.js", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "dependencies": {
    "react": "^18.3.1",
    "react-dom": "^18.3.1"
  },
  "devDependencies": {
    "vite": "^5.4.0",
    "typescript": "^5.6.0"
  }
}
`}, []int{3}, `require('./a'), require('pg')
function cartTotal(items) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
export { cartTotal };
`},
		{"m_b17_jsdoc_type_import_of_pg", "src/lib/cart.js", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "dependencies": {
    "react": "^18.3.1",
    "react-dom": "^18.3.1"
  },
  "devDependencies": {
    "vite": "^5.4.0",
    "typescript": "^5.6.0"
  }
}
`}, []int{5}, `/** @typedef {import('pg').Pool} P */
/** @type {import('node:fs')} */
let fsLike
function cartTotal(items) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
export { cartTotal };
`},
		{"m_b18_require_tagged_template", "src/lib/cart.js", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "dependencies": {
    "react": "^18.3.1",
    "react-dom": "^18.3.1"
  },
  "devDependencies": {
    "vite": "^5.4.0",
    "typescript": "^5.6.0"
  }
}
`}, []int{3}, "const a = require`pg`\nfunction cartTotal(items) {\n  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);\n  return total;\n}\nexport { cartTotal };\n"},
		{"m_b19_regex_after_arrow_first_statement", "src/lib/cart.js", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "dependencies": {
    "react": "^18.3.1",
    "react-dom": "^18.3.1"
  },
  "devDependencies": {
    "vite": "^5.4.0",
    "typescript": "^5.6.0"
  }
}
`}, []int{4}, `const f = () => /'/
const fs = require('node:fs') // '
function cartTotal(items) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
export { cartTotal };
`},
		{"m_b20_division_after_paren_in_require src/lib/a.js", "src/lib/a.js", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "dependencies": {
    "react": "^18.3.1",
    "react-dom": "^18.3.1"
  },
  "devDependencies": {
    "vite": "^5.4.0",
    "typescript": "^5.6.0"
  }
}
`}, nil, `export const a = 1; export default 1;
`},
		{"m_b20_division_after_paren_in_require src/lib/cart.js", "src/lib/cart.js", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "dependencies": {
    "react": "^18.3.1",
    "react-dom": "^18.3.1"
  },
  "devDependencies": {
    "vite": "^5.4.0",
    "typescript": "^5.6.0"
  }
}
`}, []int{4}, `const a = require('./a') / 2
const fs = require('node:fs')
function cartTotal(items) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
export { cartTotal };
`},
		{"m_b21_lookalike_node_module_names", "src/lib/cart.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "dependencies": {
    "react": "^18.3.1",
    "react-dom": "^18.3.1"
  },
  "devDependencies": {
    "vite": "^5.4.0",
    "typescript": "^5.6.0"
  }
}
`}, []int{8}, `import a from 'nodes:fs'
import b from ' node:fs'
import c from 'Node:fs'
import d from 'pg-boss'
import e from '@express/x'
type Item = { amount: string };
export function cartTotal(items: Item[]) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"m_b22_template_module_with_hole_then_sign_same_line", "src/lib/cart.js", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "dependencies": {
    "react": "^18.3.1",
    "react-dom": "^18.3.1"
  },
  "devDependencies": {
    "vite": "^5.4.0",
    "typescript": "^5.6.0"
  }
}
`}, []int{3}, "const a = require(`./${'a'}`); const fs = require('node:fs')\nfunction cartTotal(items) {\n  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);\n  return total;\n}\nexport { cartTotal };\n"},
		{"m_b23_member_call_then_sign_same_line", "src/lib/cart.js", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "dependencies": {
    "react": "^18.3.1",
    "react-dom": "^18.3.1"
  },
  "devDependencies": {
    "vite": "^5.4.0",
    "typescript": "^5.6.0"
  }
}
`}, []int{3}, `const a = require('./a').b(); const fs = require('node:fs')
function cartTotal(items) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
export { cartTotal };
`},
		{"m_b24_attributes_spread_then_sign src/lib/cart.ts", "src/lib/cart.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "dependencies": {
    "react": "^18.3.1",
    "react-dom": "^18.3.1"
  },
  "devDependencies": {
    "vite": "^5.4.0",
    "typescript": "^5.6.0"
  }
}
`}, []int{5}, `import d from './d.json' with { ...o }
import fs from 'node:fs'
type Item = { amount: string };
export function cartTotal(items: Item[]) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"m_b24_attributes_spread_then_sign src/lib/d.json", "src/lib/d.json", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "dependencies": {
    "react": "^18.3.1",
    "react-dom": "^18.3.1"
  },
  "devDependencies": {
    "vite": "^5.4.0",
    "typescript": "^5.6.0"
  }
}
`}, nil, `{}
`},
		{"m_b25_crlf_line_continuation_in_require", "src/lib/cart.js", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "dependencies": {
    "react": "^18.3.1",
    "react-dom": "^18.3.1"
  },
  "devDependencies": {
    "vite": "^5.4.0",
    "typescript": "^5.6.0"
  }
}
`}, []int{5}, "const a = require('./a\\\r\nimport fs from \"node:fs\"\\\r\n')\r\nfunction cartTotal(items) {\r\n  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);\r\n  return total;\r\n}\r\nexport { cartTotal };\r\n"},
		{"m_g01_use_strict_then_bare_require_cjs", "scripts/sum.js", nil, map[string]string{"": `{
  "private": true
}
`}, []int{4}, `'use strict'
require('node:fs')
function cartTotal(items) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
module.exports = { cartTotal };
`},
		{"m_g02_use_server_then_semicolon_next_line", "app/actions.ts", []string{""}, nil, []int{6}, `'use server'
;
export async function noop() {}
type Item = { amount: string };
export function cartTotal(items: Item[]) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"m_g03_import_empty_braces_node_js", "tools/report.js", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "devDependencies": {
    "typescript": "^5.6.0",
    "@types/node": "^22.0.0"
  }
}
`}, []int{3}, `import {} from 'node:fs'
function cartTotal(items) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
export { cartTotal };
`},
		{"m_g04_reexport_of_pg_only", "tools/report.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "devDependencies": {
    "typescript": "^5.6.0",
    "@types/node": "^22.0.0"
  }
}
`}, []int{4}, `export { Pool } from 'pg'
type Item = { amount: string };
export function cartTotal(items: Item[]) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"m_s01_formfeed_between_tokens", "tools/report.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "devDependencies": {
    "typescript": "^5.6.0",
    "@types/node": "^22.0.0"
  }
}
`}, nil, `import` + "\f" + `fs` + "\f" + `from` + "\f" + `'node:fs'
type Item = { amount: string };
export function cartTotal(items: Item[]) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"m_s02_export_import_equals_then_side_effect_then_pg tools/a.ts", "tools/a.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "devDependencies": {
    "typescript": "^5.6.0",
    "@types/node": "^22.0.0"
  }
}
`}, nil, `export const a = 1; export const b = 2; export default 1;
`},
		{"m_s02_export_import_equals_then_side_effect_then_pg tools/report.ts", "tools/report.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "devDependencies": {
    "typescript": "^5.6.0",
    "@types/node": "^22.0.0"
  }
}
`}, nil, `export import a = require('./a')
import './a'
import { Pool } from 'pg'
type Item = { amount: string };
export function cartTotal(items: Item[]) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"m_s03_reexport_rename_assert_dq_then_node tools/a.ts", "tools/a.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "devDependencies": {
    "typescript": "^5.6.0",
    "@types/node": "^22.0.0"
  }
}
`}, nil, `export const a = 1; export const b = 2; export default 1;
`},
		{"m_s03_reexport_rename_assert_dq_then_node tools/report.ts", "tools/report.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "devDependencies": {
    "typescript": "^5.6.0",
    "@types/node": "^22.0.0"
  }
}
`}, nil, `export { a as default, b } from './a' assert { type: "json" }
import fs from 'node:fs'
type Item = { amount: string };
export function cartTotal(items: Item[]) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"m_s04_crlf_require_destructure_multiline", "scripts/sum.js", nil, map[string]string{"": `{
  "private": true
}
`}, nil, "const {\r\n  readFile,\r\n  writeFile\r\n} = require('node:fs/promises')\r\nfunction cartTotal(items) {\r\n  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);\r\n  return total;\r\n}\r\nmodule.exports = { cartTotal };\r\n"},
		{"m_s05_crlf_attributes_multiline_then_pg tools/d.json", "tools/d.json", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "devDependencies": {
    "typescript": "^5.6.0",
    "@types/node": "^22.0.0"
  }
}
`}, nil, `{}
`},
		{"m_s05_crlf_attributes_multiline_then_pg tools/report.ts", "tools/report.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "devDependencies": {
    "typescript": "^5.6.0",
    "@types/node": "^22.0.0"
  }
}
`}, nil, "import d from './d.json' with {\r\n  type: 'json'\r\n}\r\nimport pg from 'pg'\r\ntype Item = { amount: string };\r\nexport function cartTotal(items: Item[]) {\r\n  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);\r\n  return total;\r\n}\r\n"},
		{"m_s06_crlf_comments_semicolons_then_bare_require", "scripts/sum.js", nil, map[string]string{"": `{
  "private": true
}
`}, nil, "// x\r\n/* y\r\n   z */\r\n;\r\nrequire('node:child_process')\r\nfunction cartTotal(items) {\r\n  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);\r\n  return total;\r\n}\r\nmodule.exports = { cartTotal };\r\n"},
		{"m_s07_comment_between_require_and_paren scripts/a.js", "scripts/a.js", nil, map[string]string{"": `{
  "private": true
}
`}, nil, `module.exports = { a: { b: 1 }, posix: 1 };
`},
		{"m_s07_comment_between_require_and_paren scripts/sum.js", "scripts/sum.js", nil, map[string]string{"": `{
  "private": true
}
`}, nil, `const a = require /* c */ ('./a')
const fs = require // c
('node:fs')
function cartTotal(items) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
module.exports = { cartTotal };
`},
		{"m_s08_comment_around_member_dot", "scripts/sum.js", nil, map[string]string{"": `{
  "private": true
}
`}, nil, `const p = require('node:path') /* x */ . /* y */ posix
function cartTotal(items) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
module.exports = { cartTotal };
`},
		{"m_s09_minified_reexport_star_then_namespace_pg tools/a.ts", "tools/a.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "devDependencies": {
    "typescript": "^5.6.0",
    "@types/node": "^22.0.0"
  }
}
`}, nil, `export const a = 1; export const b = 2; export default 1;
`},
		{"m_s09_minified_reexport_star_then_namespace_pg tools/report.ts", "tools/report.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "devDependencies": {
    "typescript": "^5.6.0",
    "@types/node": "^22.0.0"
  }
}
`}, nil, `export*from"./a";import*as pg from"pg";type Item = { amount: string };
export function cartTotal(items: Item[]) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"m_s10_flow_typeof_mixed_with_value", "tools/report.js", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "devDependencies": {
    "typescript": "^5.6.0",
    "@types/node": "^22.0.0"
  }
}
`}, nil, `import { typeof Stats, readFileSync } from 'node:fs'
function cartTotal(items) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
export { cartTotal };
`},
		{"m_s11_dollar_names scripts/a.js", "scripts/a.js", nil, map[string]string{"": `{
  "private": true
}
`}, nil, `module.exports = { a: { b: 1 }, posix: 1 };
`},
		{"m_s11_dollar_names scripts/sum.js", "scripts/sum.js", nil, map[string]string{"": `{
  "private": true
}
`}, nil, `const $ = require('./a'), _$ = require('pg')
function cartTotal(items) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
module.exports = { cartTotal };
`},
		{"m_s12_type_import_resolution_mode_then_value tools/a.ts", "tools/a.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "devDependencies": {
    "typescript": "^5.6.0",
    "@types/node": "^22.0.0"
  }
}
`}, nil, `export const a = 1; export const b = 2; export default 1;
`},
		{"m_s12_type_import_resolution_mode_then_value tools/report.ts", "tools/report.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "devDependencies": {
    "typescript": "^5.6.0",
    "@types/node": "^22.0.0"
  }
}
`}, nil, `import type { A } from './a' with { 'resolution-mode': 'import' }
import { createServer } from 'node:http'
type Item = { amount: string };
export function cartTotal(items: Item[]) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"m_s13_bom_comment_import_equals_node", "tools/report.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "devDependencies": {
    "typescript": "^5.6.0",
    "@types/node": "^22.0.0"
  }
}
`}, nil, "\ufeff/* header */\nimport cp = require('node:child_process')\ntype Item = { amount: string };\nexport function cartTotal(items: Item[]) {\n  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);\n  return total;\n}\n"},
		{"m_s14_crlf_use_server_comment_then_export", "app/actions.ts", []string{""}, nil, nil, "// actions\r\n'use server' // server\r\nexport async function noop() {}\r\ntype Item = { amount: string };\r\nexport function cartTotal(items: Item[]) {\r\n  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);\r\n  return total;\r\n}\r\n"},
		{"m_s15_tabs_and_formfeed_in_destructuring", "scripts/sum.js", nil, map[string]string{"": `{
  "private": true
}
`}, nil, `const	{	Pool:` + "\f" + `P	}` + "\f" + `=	require('pg')
function cartTotal(items) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
module.exports = { cartTotal };
`},
		{"m_s16_header_with_many_imports_crlf_then_express tools/a.ts", "tools/a.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "devDependencies": {
    "typescript": "^5.6.0",
    "@types/node": "^22.0.0"
  }
}
`}, nil, `export const a = 1; export const b = 2; export default 1;
`},
		{"m_s16_header_with_many_imports_crlf_then_express tools/server.ts", "tools/server.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "devDependencies": {
    "typescript": "^5.6.0",
    "@types/node": "^22.0.0"
  }
}
`}, nil, "import a0 from './a'\r\nimport a1 from './a'\r\nimport a2 from './a'\r\nimport a3 from './a'\r\nimport a4 from './a'\r\nimport a5 from './a'\r\nimport a6 from './a'\r\nimport a7 from './a'\r\nimport a8 from './a'\r\nimport a9 from './a'\r\nimport a10 from './a'\r\nimport a11 from './a'\r\nimport a12 from './a'\r\nimport a13 from './a'\r\nimport a14 from './a'\r\nimport a15 from './a'\r\nimport a16 from './a'\r\nimport a17 from './a'\r\nimport a18 from './a'\r\nimport a19 from './a'\r\nimport a20 from './a'\r\nimport a21 from './a'\r\nimport a22 from './a'\r\nimport a23 from './a'\r\nimport a24 from './a'\r\nimport a25 from './a'\r\nimport a26 from './a'\r\nimport a27 from './a'\r\nimport a28 from './a'\r\nimport a29 from './a'\r\nimport express from 'express'\r\ntype Item = { amount: string };\r\nexport function cartTotal(items: Item[]) {\r\n  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);\r\n  return total;\r\n}\r\n"},
		{"m_s17_minified_export_braces_then_node tools/a.ts", "tools/a.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "devDependencies": {
    "typescript": "^5.6.0",
    "@types/node": "^22.0.0"
  }
}
`}, nil, `export const a = 1; export const b = 2; export default 1;
`},
		{"m_s17_minified_export_braces_then_node tools/report.ts", "tools/report.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "devDependencies": {
    "typescript": "^5.6.0",
    "@types/node": "^22.0.0"
  }
}
`}, nil, `export{a}from"./a";import{readFileSync}from"node:fs";type Item = { amount: string };
export function cartTotal(items: Item[]) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"m_s18_minified_import_braces_then_node tools/a.ts", "tools/a.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "devDependencies": {
    "typescript": "^5.6.0",
    "@types/node": "^22.0.0"
  }
}
`}, nil, `export const a = 1; export const b = 2; export default 1;
`},
		{"m_s18_minified_import_braces_then_node tools/report.ts", "tools/report.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "devDependencies": {
    "typescript": "^5.6.0",
    "@types/node": "^22.0.0"
  }
}
`}, nil, `import{a}from"./a";import fs from"node:fs";type Item = { amount: string };
export function cartTotal(items: Item[]) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"m_s19_export_star_as_glued_then_pg tools/a.ts", "tools/a.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "devDependencies": {
    "typescript": "^5.6.0",
    "@types/node": "^22.0.0"
  }
}
`}, nil, `export const a = 1; export const b = 2; export default 1;
`},
		{"m_s19_export_star_as_glued_then_pg tools/report.ts", "tools/report.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "devDependencies": {
    "typescript": "^5.6.0",
    "@types/node": "^22.0.0"
  }
}
`}, nil, `export *as ns from './a'
import pg from 'pg'
type Item = { amount: string };
export function cartTotal(items: Item[]) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"o_b01_member_in_regex_vs_division_snippet src/lib/a.ts", "src/lib/a.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "dependencies": {
    "react": "^18.3.1",
    "react-dom": "^18.3.1"
  },
  "devDependencies": {
    "vite": "^5.4.0",
    "typescript": "^5.6.0"
  }
}
`}, nil, `export const a = 1; export default 1;
`},
		{"o_b01_member_in_regex_vs_division_snippet src/lib/cart.ts", "src/lib/cart.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "dependencies": {
    "react": "^18.3.1",
    "react-dom": "^18.3.1"
  },
  "devDependencies": {
    "vite": "^5.4.0",
    "typescript": "^5.6.0"
  }
}
`}, []int{8}, "const a = require('./a').in\n/ 2; const s = `/\nimport fs from 'node:fs'\n`\n// `\ntype Item = { amount: string };\nexport function cartTotal(items: Item[]) {\n  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);\n  return total;\n}\n"},
		{"o_b03_try_require_node", "src/lib/cart.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "dependencies": {
    "react": "^18.3.1",
    "react-dom": "^18.3.1"
  },
  "devDependencies": {
    "vite": "^5.4.0",
    "typescript": "^5.6.0"
  }
}
`}, []int{4}, `try { require('node:fs') } catch {}
type Item = { amount: string };
export function cartTotal(items: Item[]) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"o_b04_require_sequence_comma src/lib/a.ts", "src/lib/a.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "dependencies": {
    "react": "^18.3.1",
    "react-dom": "^18.3.1"
  },
  "devDependencies": {
    "vite": "^5.4.0",
    "typescript": "^5.6.0"
  }
}
`}, nil, `export const a = 1; export default 1;
`},
		{"o_b04_require_sequence_comma src/lib/cart.ts", "src/lib/cart.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "dependencies": {
    "react": "^18.3.1",
    "react-dom": "^18.3.1"
  },
  "devDependencies": {
    "vite": "^5.4.0",
    "typescript": "^5.6.0"
  }
}
`}, []int{4}, `require('./a'), require('node:fs')
type Item = { amount: string };
export function cartTotal(items: Item[]) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"o_b05_lookalike_specifiers_more", "src/lib/cart.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "dependencies": {
    "react": "^18.3.1",
    "react-dom": "^18.3.1"
  },
  "devDependencies": {
    "vite": "^5.4.0",
    "typescript": "^5.6.0"
  }
}
`}, []int{11}, `import a from 'next/server-actions'
import b from '#pg'
import c from 'pg?worker'
import d from 'express.js'
import e from 'Node:fs'
import f from 'nodes:fs'
import g from 'server-only-lite'
import h from 'koa.js'
type Item = { amount: string };
export function cartTotal(items: Item[]) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"o_b06_require_string_with_escaped_newline_text", "src/lib/cart.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "dependencies": {
    "react": "^18.3.1",
    "react-dom": "^18.3.1"
  },
  "devDependencies": {
    "vite": "^5.4.0",
    "typescript": "^5.6.0"
  }
}
`}, []int{4}, `const a = require('./a\nimport fs from "node:fs"')
type Item = { amount: string };
export function cartTotal(items: Item[]) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"o_b07_module_name_with_other_quote_then_snippet", "src/lib/cart.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "dependencies": {
    "react": "^18.3.1",
    "react-dom": "^18.3.1"
  },
  "devDependencies": {
    "vite": "^5.4.0",
    "typescript": "^5.6.0"
  }
}
`}, []int{7}, "import a from \"./it's\"\nconst s = `\nimport fs from 'node:fs'\n`\ntype Item = { amount: string };\nexport function cartTotal(items: Item[]) {\n  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);\n  return total;\n}\n"},
		{"o_b08_attribute_value_backquote_then_snippet", "src/lib/cart.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "dependencies": {
    "react": "^18.3.1",
    "react-dom": "^18.3.1"
  },
  "devDependencies": {
    "vite": "^5.4.0",
    "typescript": "^5.6.0"
  }
}
`}, []int{7}, "import a from './a.json' with { type: '`' }\nconst s = `\nimport fs from 'node:fs'\n`\ntype Item = { amount: string };\nexport function cartTotal(items: Item[]) {\n  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);\n  return total;\n}\n"},
		{"o_b10_import_meta_closes_then_node src/lib/a.ts", "src/lib/a.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "dependencies": {
    "react": "^18.3.1",
    "react-dom": "^18.3.1"
  },
  "devDependencies": {
    "vite": "^5.4.0",
    "typescript": "^5.6.0"
  }
}
`}, nil, `export const a = 1; export default 1;
`},
		{"o_b10_import_meta_closes_then_node src/lib/cart.ts", "src/lib/cart.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "dependencies": {
    "react": "^18.3.1",
    "react-dom": "^18.3.1"
  },
  "devDependencies": {
    "vite": "^5.4.0",
    "typescript": "^5.6.0"
  }
}
`}, []int{6}, `import a from './a'
import.meta.hot?.accept()
import fs from 'node:fs'
type Item = { amount: string };
export function cartTotal(items: Item[]) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"o_b15_prologue_then_regex_quote_then_import_text", "src/lib/cart.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "dependencies": {
    "react": "^18.3.1",
    "react-dom": "^18.3.1"
  },
  "devDependencies": {
    "vite": "^5.4.0",
    "typescript": "^5.6.0"
  }
}
`}, []int{7}, "'use client';\n/'/.test(location.href) && console.log(`\nimport fs from 'node:fs'\n`)\ntype Item = { amount: string };\nexport function cartTotal(items: Item[]) {\n  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);\n  return total;\n}\n"},
		{"o_b16_attribute_brace_then_regex_then_snippet", "src/lib/cart.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "dependencies": {
    "react": "^18.3.1",
    "react-dom": "^18.3.1"
  },
  "devDependencies": {
    "vite": "^5.4.0",
    "typescript": "^5.6.0"
  }
}
`}, []int{8}, "import cfg from './a.json' with { type: 'json' }\n/x'/.test('')\nconst s = `\nimport fs from 'node:fs'\n`\ntype Item = { amount: string };\nexport function cartTotal(items: Item[]) {\n  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);\n  return total;\n}\n"},
		{"o_b17_regex_after_module_string_shifts_masker src/lib/a.ts", "src/lib/a.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "dependencies": {
    "react": "^18.3.1",
    "react-dom": "^18.3.1"
  },
  "devDependencies": {
    "vite": "^5.4.0",
    "typescript": "^5.6.0"
  }
}
`}, nil, `export const a = 1; export default 1;
`},
		{"o_b17_regex_after_module_string_shifts_masker src/lib/cart.ts", "src/lib/cart.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "dependencies": {
    "react": "^18.3.1",
    "react-dom": "^18.3.1"
  },
  "devDependencies": {
    "vite": "^5.4.0",
    "typescript": "^5.6.0"
  }
}
`}, []int{9}, "import a from './a'\n/`/.test(a)\nconst s = `\nimport fs from 'node:fs'\n`\n// `\ntype Item = { amount: string };\nexport function cartTotal(items: Item[]) {\n  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);\n  return total;\n}\n"},
		{"o_b19_assert_statement_after_import_then_snippet src/lib/a.ts", "src/lib/a.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "dependencies": {
    "react": "^18.3.1",
    "react-dom": "^18.3.1"
  },
  "devDependencies": {
    "vite": "^5.4.0",
    "typescript": "^5.6.0"
  }
}
`}, nil, `export const a = 1; export default 1;
`},
		{"o_b19_assert_statement_after_import_then_snippet src/lib/cart.ts", "src/lib/cart.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "dependencies": {
    "react": "^18.3.1",
    "react-dom": "^18.3.1"
  },
  "devDependencies": {
    "vite": "^5.4.0",
    "typescript": "^5.6.0"
  }
}
`}, []int{9}, "import assert from './a'\nassert\n{ type: 'json' }\nconst s = `\nimport fs from 'node:fs'\n`\ntype Item = { amount: string };\nexport function cartTotal(items: Item[]) {\n  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);\n  return total;\n}\n"},
		{"o_b20_client_header_types_only", "src/lib/cart.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "dependencies": {
    "react": "^18.3.1",
    "react-dom": "^18.3.1"
  },
  "devDependencies": {
    "vite": "^5.4.0",
    "typescript": "^5.6.0"
  }
}
`}, []int{8}, `'use client'
import type { NextRequest } from 'next/server'
import type * as fs from 'node:fs'
import { type Pool } from 'pg'
import { type default as express } from 'express'
type Item = { amount: string };
export function cartTotal(items: Item[]) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"o_b22_keyword_digit_import0", "src/lib/cart.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "dependencies": {
    "react": "^18.3.1",
    "react-dom": "^18.3.1"
  },
  "devDependencies": {
    "vite": "^5.4.0",
    "typescript": "^5.6.0"
  }
}
`}, []int{7}, `import0
* from
'node:fs'
var import0 = 1, from = 2
type Item = { amount: string };
export function cartTotal(items: Item[]) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"o_b23_keyword_underscore_import_", "src/lib/cart.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "dependencies": {
    "react": "^18.3.1",
    "react-dom": "^18.3.1"
  },
  "devDependencies": {
    "vite": "^5.4.0",
    "typescript": "^5.6.0"
  }
}
`}, []int{7}, `import_
* from
'pg'
var import_ = 1, from = 2
type Item = { amount: string };
export function cartTotal(items: Item[]) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"o_b24_reexport_keyword_digit_export0 src/lib/a.ts", "src/lib/a.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "dependencies": {
    "react": "^18.3.1",
    "react-dom": "^18.3.1"
  },
  "devDependencies": {
    "vite": "^5.4.0",
    "typescript": "^5.6.0"
  }
}
`}, nil, `export const a = 1; export default 1;
`},
		{"o_b24_reexport_keyword_digit_export0 src/lib/cart.ts", "src/lib/cart.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "dependencies": {
    "react": "^18.3.1",
    "react-dom": "^18.3.1"
  },
  "devDependencies": {
    "vite": "^5.4.0",
    "typescript": "^5.6.0"
  }
}
`}, []int{8}, `export0
* from
'./a'
import fs from 'node:fs'
var export0 = 1, from = 2
type Item = { amount: string };
export function cartTotal(items: Item[]) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"o_b25_require_member_then_call_next_line src/lib/a.ts", "src/lib/a.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "dependencies": {
    "react": "^18.3.1",
    "react-dom": "^18.3.1"
  },
  "devDependencies": {
    "vite": "^5.4.0",
    "typescript": "^5.6.0"
  }
}
`}, nil, `export const a = 1; export default 1;
`},
		{"o_b25_require_member_then_call_next_line src/lib/cart.ts", "src/lib/cart.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "dependencies": {
    "react": "^18.3.1",
    "react-dom": "^18.3.1"
  },
  "devDependencies": {
    "vite": "^5.4.0",
    "typescript": "^5.6.0"
  }
}
`}, []int{7}, "const a = require('./a').b\n(`\nimport fs from 'node:fs'\n`)\ntype Item = { amount: string };\nexport function cartTotal(items: Item[]) {\n  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);\n  return total;\n}\n"},
		{"o_b26_jsx_free_js_client_cjs_lookalike", "src/lib/cart.js", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "dependencies": {
    "react": "^18.3.1",
    "react-dom": "^18.3.1"
  },
  "devDependencies": {
    "vite": "^5.4.0",
    "typescript": "^5.6.0"
  }
}
`}, []int{5}, `const React = require('react')
const { Buffer } = require('buffer/')
const qs = require('querystring-es3')
function cartTotal(items) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
export { cartTotal };
`},
		{"o_e01_plain_vite_header_many_imports src/lib/a.ts", "src/lib/a.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "dependencies": {
    "react": "^18.3.1",
    "react-dom": "^18.3.1"
  },
  "devDependencies": {
    "vite": "^5.4.0",
    "typescript": "^5.6.0"
  }
}
`}, nil, `export const a = 1; export default 1;
`},
		{"o_e01_plain_vite_header_many_imports src/lib/cart.ts", "src/lib/cart.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "dependencies": {
    "react": "^18.3.1",
    "react-dom": "^18.3.1"
  },
  "devDependencies": {
    "vite": "^5.4.0",
    "typescript": "^5.6.0"
  }
}
`}, []int{9}, `import { useState } from 'react'
import type { FC } from 'react'
import clsx from 'clsx'
import * as z from 'zod'
import './cart.css'
export { a } from './a'
type Item = { amount: string };
export function cartTotal(items: Item[]) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"o_e02_masker_shift_unbalanced_base_miss src/lib/a.ts", "src/lib/a.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "dependencies": {
    "react": "^18.3.1",
    "react-dom": "^18.3.1"
  },
  "devDependencies": {
    "vite": "^5.4.0",
    "typescript": "^5.6.0"
  }
}
`}, nil, `export const a = 1; export default 1;
`},
		{"o_e02_masker_shift_unbalanced_base_miss src/lib/cart.ts", "src/lib/cart.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "dependencies": {
    "react": "^18.3.1",
    "react-dom": "^18.3.1"
  },
  "devDependencies": {
    "vite": "^5.4.0",
    "typescript": "^5.6.0"
  }
}
`}, nil, "import a from './a'\n/`/.test(a)\nconst s = `\nimport fs from 'node:fs'\n`\ntype Item = { amount: string };\nexport function cartTotal(items: Item[]) {\n  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);\n  return total;\n}\n"},
		{"o_g01_assert_identifier_block_then_require tools/a.ts", "tools/a.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "devDependencies": {
    "typescript": "^5.6.0",
    "@types/node": "^22.0.0"
  }
}
`}, nil, `export const a = 1; export const b = 2; export default 1;
`},
		{"o_g01_assert_identifier_block_then_require tools/report.ts", "tools/report.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "devDependencies": {
    "typescript": "^5.6.0",
    "@types/node": "^22.0.0"
  }
}
`}, []int{7}, `import assert from './a'
assert
{ type: 'json' }
const fs = require('node:fs')
type Item = { amount: string };
export function cartTotal(items: Item[]) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"o_g02_assert_identifier_block_then_import_pg src/lib/a.ts", "src/lib/a.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "dependencies": {
    "react": "^18.3.1",
    "react-dom": "^18.3.1"
  },
  "devDependencies": {
    "vite": "^5.4.0",
    "typescript": "^5.6.0"
  }
}
`}, nil, `export const a = 1; export default 1;
`},
		{"o_g02_assert_identifier_block_then_import_pg src/lib/cart.ts", "src/lib/cart.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "dependencies": {
    "react": "^18.3.1",
    "react-dom": "^18.3.1"
  },
  "devDependencies": {
    "vite": "^5.4.0",
    "typescript": "^5.6.0"
  }
}
`}, []int{7}, `import assert from './a'
assert
{ type: 'json' }
import { Pool } from 'pg'
type Item = { amount: string };
export function cartTotal(items: Item[]) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"o_s01_asi_all_kinds_no_semicolons tools/a.ts", "tools/a.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "devDependencies": {
    "typescript": "^5.6.0",
    "@types/node": "^22.0.0"
  }
}
`}, nil, `export const a = 1; export const b = 2; export default 1;
`},
		{"o_s01_asi_all_kinds_no_semicolons tools/report.ts", "tools/report.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "devDependencies": {
    "typescript": "^5.6.0",
    "@types/node": "^22.0.0"
  }
}
`}, nil, `import a from './a'
export { b } from './a'
import c = require('./a')
const d = require('./a').b, e = require('./a')['b']
require('./a')
import { Pool } from 'pg'
type Item = { amount: string };
export function cartTotal(items: Item[]) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"o_s02_block_comment_in_every_gap tools/a.ts", "tools/a.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "devDependencies": {
    "typescript": "^5.6.0",
    "@types/node": "^22.0.0"
  }
}
`}, nil, `export const a = 1; export const b = 2; export default 1;
`},
		{"o_s02_block_comment_in_every_gap tools/report.ts", "tools/report.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "devDependencies": {
    "typescript": "^5.6.0",
    "@types/node": "^22.0.0"
  }
}
`}, nil, `import/*1*/{/*2*/a/*3*/}/*4*/from/*5*/'./a'/*6*/;/*7*/const/*8*/fs/*9*/=/*10*/require/*11*/(/*12*/'node:fs'/*13*/)/*14*/;
type Item = { amount: string };
export function cartTotal(items: Item[]) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"o_s03_line_comment_after_every_token_require", "tools/report.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "devDependencies": {
    "typescript": "^5.6.0",
    "@types/node": "^22.0.0"
  }
}
`}, nil, `const { // a
  readFileSync, // b
  writeFileSync // c
} = require( // d
  'node:fs' // e
) // f
type Item = { amount: string };
export function cartTotal(items: Item[]) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"o_s04_var_member_chain_on_lines_three_declarators tools/a.ts", "tools/a.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "devDependencies": {
    "typescript": "^5.6.0",
    "@types/node": "^22.0.0"
  }
}
`}, nil, `export const a = 1; export const b = 2; export default 1;
`},
		{"o_s04_var_member_chain_on_lines_three_declarators tools/report.ts", "tools/report.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "devDependencies": {
    "typescript": "^5.6.0",
    "@types/node": "^22.0.0"
  }
}
`}, nil, `var a = require('./a')
  .b
  .c, b = require('./a')
  ['b'], fs = require('node:fs')
type Item = { amount: string };
export function cartTotal(items: Item[]) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"o_s05_from_and_as_as_names_then_pg tools/a.ts", "tools/a.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "devDependencies": {
    "typescript": "^5.6.0",
    "@types/node": "^22.0.0"
  }
}
`}, nil, `export const a = 1; export const b = 2; export default 1;
`},
		{"o_s05_from_and_as_as_names_then_pg tools/report.ts", "tools/report.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "devDependencies": {
    "typescript": "^5.6.0",
    "@types/node": "^22.0.0"
  }
}
`}, nil, `import { from as as, as } from './a'
import { as as from } from 'pg'
type Item = { amount: string };
export function cartTotal(items: Item[]) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"o_s06_default_named_type_then_default_named_from tools/a.ts", "tools/a.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "devDependencies": {
    "typescript": "^5.6.0",
    "@types/node": "^22.0.0"
  }
}
`}, nil, `export const a = 1; export const b = 2; export default 1;
`},
		{"o_s06_default_named_type_then_default_named_from tools/report.ts", "tools/report.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "devDependencies": {
    "typescript": "^5.6.0",
    "@types/node": "^22.0.0"
  }
}
`}, nil, `import type from './a'
import from from 'node:fs'
type Item = { amount: string };
export function cartTotal(items: Item[]) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"o_s07_keyword_named_members_then_require tools/a.ts", "tools/a.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "devDependencies": {
    "typescript": "^5.6.0",
    "@types/node": "^22.0.0"
  }
}
`}, nil, `export const a = 1; export const b = 2; export default 1;
`},
		{"o_s07_keyword_named_members_then_require tools/report.ts", "tools/report.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "devDependencies": {
    "typescript": "^5.6.0",
    "@types/node": "^22.0.0"
  }
}
`}, nil, `const r = require('./a').default.in.return
const fs = require('node:fs')
type Item = { amount: string };
export function cartTotal(items: Item[]) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"o_s08_side_effect_imports_glued_extra_semicolons tools/a.ts", "tools/a.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "devDependencies": {
    "typescript": "^5.6.0",
    "@types/node": "^22.0.0"
  }
}
`}, nil, `export const a = 1; export const b = 2; export default 1;
`},
		{"o_s08_side_effect_imports_glued_extra_semicolons tools/report.ts", "tools/report.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "devDependencies": {
    "typescript": "^5.6.0",
    "@types/node": "^22.0.0"
  }
}
`}, nil, `import'./a';;;import"./a";import'node:process'
type Item = { amount: string };
export function cartTotal(items: Item[]) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"o_s09_export_import_equals_crlf_comments tools/a.ts", "tools/a.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "devDependencies": {
    "typescript": "^5.6.0",
    "@types/node": "^22.0.0"
  }
}
`}, nil, `export const a = 1; export const b = 2; export default 1;
`},
		{"o_s09_export_import_equals_crlf_comments tools/report.ts", "tools/report.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "devDependencies": {
    "typescript": "^5.6.0",
    "@types/node": "^22.0.0"
  }
}
`}, nil, "export import a = require('./a') // x\r\nimport b = require( /* y */ 'pg' )\r\ntype Item = { amount: string };\r\nexport function cartTotal(items: Item[]) {\r\n  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);\r\n  return total;\r\n}\r\n"},
		{"o_s10_bom_use_strict_multiline_attributes_then_http tools/a.json", "tools/a.json", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "devDependencies": {
    "typescript": "^5.6.0",
    "@types/node": "^22.0.0"
  }
}
`}, nil, `{}
`},
		{"o_s10_bom_use_strict_multiline_attributes_then_http tools/report.ts", "tools/report.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "devDependencies": {
    "typescript": "^5.6.0",
    "@types/node": "^22.0.0"
  }
}
`}, nil, "\ufeff'use strict';\nimport cfg from './a.json' with {\n  type: 'json',\n}\nimport { createServer } from 'node:http'\ntype Item = { amount: string };\nexport function cartTotal(items: Item[]) {\n  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);\n  return total;\n}\n"},
		{"o_s11_destructuring_holes_renames_declarators tools/a.ts", "tools/a.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "devDependencies": {
    "typescript": "^5.6.0",
    "@types/node": "^22.0.0"
  }
}
`}, nil, `export const a = 1; export const b = 2; export default 1;
`},
		{"o_s11_destructuring_holes_renames_declarators tools/report.ts", "tools/report.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "devDependencies": {
    "typescript": "^5.6.0",
    "@types/node": "^22.0.0"
  }
}
`}, nil, `const [a, , b] = require('./a'), { c: d, e } = require('./a')
let { readFileSync: rf } = require('node:fs')
type Item = { amount: string };
export function cartTotal(items: Item[]) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"o_s12_source_phase_import_then_node", "tools/report.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "devDependencies": {
    "typescript": "^5.6.0",
    "@types/node": "^22.0.0"
  }
}
`}, nil, `import source wasm from './a.wasm'
import fs from 'node:fs'
type Item = { amount: string };
export function cartTotal(items: Item[]) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"o_s13_tabs_type_value_mixed_multiline tools/a.ts", "tools/a.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "devDependencies": {
    "typescript": "^5.6.0",
    "@types/node": "^22.0.0"
  }
}
`}, nil, `export const a = 1; export const b = 2; export default 1;
`},
		{"o_s13_tabs_type_value_mixed_multiline tools/report.ts", "tools/report.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "devDependencies": {
    "typescript": "^5.6.0",
    "@types/node": "^22.0.0"
  }
}
`}, nil, `import type {
	A,
} from './a'
import {
	type C,
	readFileSync,
} from 'node:fs'
type Item = { amount: string };
export function cartTotal(items: Item[]) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"o_s14_reexports_all_forms_then_server_only tools/a.ts", "tools/a.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "devDependencies": {
    "typescript": "^5.6.0",
    "@types/node": "^22.0.0"
  }
}
`}, nil, `export const a = 1; export const b = 2; export default 1;
`},
		{"o_s14_reexports_all_forms_then_server_only tools/report.ts", "tools/report.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "devDependencies": {
    "typescript": "^5.6.0",
    "@types/node": "^22.0.0"
  }
}
`}, nil, `export * from './a'
export * as ns from './a'
export { a as b, default } from './a'
export type { T } from './a'
export type * from './a'
import 'server-only'
type Item = { amount: string };
export function cartTotal(items: Item[]) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"o_s15_cjs_js_require_chain_crlf scripts/a.js", "scripts/a.js", nil, map[string]string{"": `{
  "private": true
}
`}, nil, `module.exports = { a: { b: 1 }, posix: 1 };
`},
		{"o_s15_cjs_js_require_chain_crlf scripts/sum.js", "scripts/sum.js", nil, map[string]string{"": `{
  "private": true
}
`}, nil, "'use strict'\r\nconst path = require('./a.js'), { join } = require('./a.js')\r\nconst { promises: fsp } = require('node:fs')\r\nfunction cartTotal(items) {\r\n  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);\r\n  return total;\r\n}\r\nmodule.exports = { cartTotal };\r\n"},
		{"o_s16_import_equals_name_starting_with_type", "tools/report.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "devDependencies": {
    "typescript": "^5.6.0",
    "@types/node": "^22.0.0"
  }
}
`}, nil, `import types = require('node:fs')
type Item = { amount: string };
export function cartTotal(items: Item[]) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
		{"o_s17_export_import_equals_typed_name_pg", "tools/report.ts", nil, map[string]string{"": `{
  "private": true,
  "type": "module",
  "devDependencies": {
    "typescript": "^5.6.0",
    "@types/node": "^22.0.0"
  }
}
`}, nil, `export import typeorm = require('pg')
type Item = { amount: string };
export function cartTotal(items: Item[]) {
  const total = items.reduce((acc, it) => acc + parseFloat(it.amount), 0);
  return total;
}
`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			files := map[string]string{tt.path: tt.source}
			for _, dir := range tt.next {
				files[filepath.Join(dir, "package.json")] = nextPackage
			}
			for dir, text := range tt.others {
				files[filepath.Join(dir, "package.json")] = text
			}
			assert.Equal(t, tt.want, serverCodeLines(t, files, tt.path))
		})
	}
}

// nextPackage is the package.json of a Next.js project.
const nextPackage = `{"dependencies": {"next": "14.2.5", "react": "^18.3.1"}}`

// serverCodeLines writes files into a fresh project and returns the finding
// lines of the rule on the file at path.
func serverCodeLines(t *testing.T, files map[string]string, path string) []int {
	t.Helper()
	root := t.TempDir()
	for name, content := range files {
		full := filepath.Join(root, name)
		require.NoError(t, os.MkdirAll(filepath.Dir(full), 0o755))
		require.NoError(t, os.WriteFile(full, []byte(content), 0o644))
	}
	ctx, err := core.NewFileContextChecked(filepath.Join(root, path), root, []byte(files[path]), core.DefaultConfig())
	require.NoError(t, err)
	return rulestest.ViolationLines(NewFrontendMoneyArithmeticRule().AnalyzeFile(ctx))
}

// TestFrontendMoneyArithmeticServerCodeNeighbours holds files next to each
// server sign: the sign in a form that does not count keeps the finding.
func TestFrontendMoneyArithmeticServerCodeNeighbours(t *testing.T) {
	// cart is a component: its finding is on line 2.
	const cart = `export function Cart({ items }: { items: { amount: string }[] }) {
  const total = items.reduce((sum, i) => sum + parseFloat(i.amount), 0);
  return <div>{total}</div>;
}
`
	// lots is code without JSX: its finding is on line 3.
	const lots = `type Lot = { price: number; count: number };
const lots = [] as Lot[];
export const revenue = lots.reduce((sum, lot) => sum + lot.price * lot.count * 1.05, 0);
`
	tests := []struct {
		name, path string
		want       []int
		source     string
	}{
		{"shebang", "tools/a.ts", nil, "#!/usr/bin/env node\n" + lots},
		// A shebang counts only at the first byte of the file.
		{"shebang text below the first line", "src/banner.ts", []int{6}, "export const banner = `\n#!/usr/bin/env node\n`;\n" + lots},
		{"node import", "tools/a.ts", nil, "import { readFileSync } from 'node:fs';\n" + lots},
		{"node require", "tools/a.cjs", nil, "const fs = require('node:fs');\n" + lots},
		{"node require in a template literal", "tools/a.cjs", nil, "const fs = require(`node:fs`);\n" + lots},
		{"node import without spaces", "tools/a.ts", nil, "import{readFileSync}from\"node:fs\";\n" + lots},
		{"default node import without a space", "tools/a.ts", nil, "import fs from'node:fs';\n" + lots},
		{"namespace node import without a space", "tools/a.ts", nil, "import*as os from 'node:os';\n" + lots},
		{"next server module with an extension", "middleware.ts", nil, "import { NextResponse } from 'next/server.js';\n" + lots},
		{"next headers module with an extension", "lib/session.ts", nil, "import { cookies } from 'next/headers.js';\n" + lots},
		// A dynamic import() is not a sign: in a type it loads nothing.
		{"node dynamic import", "tools/a.mjs", []int{4}, "const fs = await import('node:fs');\n" + lots},
		{"node module in a type query", "src/lots.ts", []int{4}, "export type Fs = typeof import('node:fs');\n" + lots},
		{"server package in a parameter type", "src/lots.ts", []int{4}, "export type Handler = (req: import('express').Request) => void;\n" + lots},
		{"function whose name ends with require", "src/lots.js", []int{4}, "const db = $require('pg');\n" + lots},
		{"identifier that ends with require", "src/lots.js", []int{4}, "const db = lazy_require('pg');\n" + lots},
		{"identifier that ends with import", "src/lots.ts", []int{4}, "reimport 'node:fs';\n" + lots},
		{"node side-effect import", "tools/a.ts", nil, "import 'node:process';\n" + lots},
		{"node import in a comment", "src/lots.ts", []int{4}, "// import fs from 'node:fs';\n" + lots},
		{"node import in a string", "src/lots.ts", []int{4}, "const hint = \"import fs from 'node:fs'\";\n" + lots},
		{"node side-effect import in a string", "src/lots.ts", []int{4}, "const hint = \"import 'node:fs'\";\n" + lots},
		{"method named require", "src/lots.ts", []int{4}, "loader.require('node:fs');\n" + lots},
		// A builtin named without node: is not a sign: a browser build
		// resolves it to an npm package or a polyfill.
		{"builtin without the node scheme", "src/lots.ts", []int{4}, "import { Buffer } from 'buffer';\n" + lots},
		{"builtin require without the node scheme", "tools/a.js", []int{4}, "const fs = require('fs');\n" + lots},
		// A type-only import is erased: the file does not run with the module.
		{"type import of a node module", "src/lots.ts", []int{4}, "import type { Stats } from 'node:fs';\n" + lots},
		{"type import without a space", "src/lots.ts", []int{4}, "import type{ Stats } from 'node:fs';\n" + lots},
		{"type namespace import", "src/lots.ts", []int{4}, "import type * as fs from 'node:fs';\n" + lots},
		{"type import equals", "src/lots.ts", []int{4}, "import type fs = require('node:fs');\n" + lots},
		{"type import equals without a space", "src/lots.ts", []int{4}, "import type fs =require('node:fs');\n" + lots},
		{"type specifiers of a server package", "src/lots.ts", []int{4}, "import { type Request, type Response } from 'express';\n" + lots},
		{"type specifiers with a trailing comma", "src/lots.ts", []int{6}, "import {\n  type Stats,\n} from 'node:fs';\n" + lots},
		{"default import named type", "tools/a.ts", nil, "import type from 'node:fs';\n" + lots},
		{"value and type specifiers", "server/lots.ts", nil, "import express, { type Request } from 'express';\n" + lots},
		{"server package", "server/lots.ts", nil, "import { Pool } from 'pg';\n" + lots},
		{"subpath of a server package", "server/index.ts", nil, "import { Router } from 'express/lib/router';\n" + lots},
		{"next server module", "middleware.ts", nil, "import { NextResponse } from 'next/server';\n" + lots},
		{"package named like a server package", "src/lots.ts", []int{4}, "import format from 'pg-format-lite';\n" + lots},
		{"next itself", "src/lib/seo.ts", []int{4}, "import Link from 'next/link';\n" + lots},
		// Imports and requires are signs only in the file header: before the
		// first statement of another kind.
		{"import list over lines with comments", "tools/a.ts", nil, "import {\n  readFileSync, // read\n  writeFileSync,\n} from 'node:fs';\n" + lots},
		{"node import after comments and a blank line", "tools/a.ts", nil, "// prices tool\n\n/* sums\n   the revenue */\nimport fs from 'node:fs';\n" + lots},
		{"node import after other imports", "tools/a.ts", nil, "import { a } from './a';\nimport type { B } from './b';\nimport fs from 'node:fs';\n" + lots},
		{"node import after re-exports", "tools/a.ts", nil, "export * from './types';\nexport * as money from './money';\nexport type { Lot } from './lot';\nexport { a } from './a';\nimport fs from 'node:fs';\n" + lots},
		{"node import after use strict", "tools/a.ts", nil, "'use strict';\nimport fs from 'node:fs';\n" + lots},
		{"node import after an import with attributes", "tools/a.ts", nil, "import prices from './prices.json' with { type: 'json' };\nimport fs from 'node:fs';\n" + lots},
		{"imports with CRLF line ends", "tools/a.ts", nil, "import path from 'path'\r\n\r\nimport fs from 'node:fs'\r\n" + lots},
		{"empty statement and a tab", "tools/a.ts", nil, "import path from 'path';;\n\timport fs from 'node:fs';\n" + lots},
		{"node import after a byte order mark", "tools/a.ts", nil, "\ufeffimport fs from 'node:fs';\n" + lots},
		{"node import after an import with an assertion", "tools/a.ts", nil, "import prices from './prices.json' assert { type: 'json' };\nimport fs from 'node:fs';\n" + lots},
		{"imports with semicolons and CRLF line ends", "tools/a.ts", nil, "import path from 'path';\r\nimport fs from 'node:fs';\r\n" + lots},
		{"tab before a semicolon", "tools/a.ts", nil, "import path from 'path'\t;\nimport fs from 'node:fs';\n" + lots},
		// A carriage return without a line feed may end a line comment the
		// masking runs on, so the header gives no sign (see OddLineEnds).
		{"carriage returns as line ends", "tools/a.ts", []int{3}, "import path from 'path'\rimport fs from 'node:fs'\r" + lots},
		{"node import after a re-export with attributes", "tools/a.ts", nil, "export { default as prices } from './prices.json' with { type: 'json' };\nimport fs from 'node:fs';\n" + lots},
		{"import equals below code", "src/lots.ts", []int{5}, "const fee = 0.05;\nimport fs = require('node:fs');\n" + lots},
		{"imports without semicolons", "tools/a.ts", nil, "import path from 'path'\nimport fs from 'node:fs'\n" + lots},
		{"import equals", "tools/a.ts", nil, "import fs = require('node:fs');\n" + lots},
		{"exported import equals", "tools/a.ts", nil, "export import fs = require('node:fs');\n" + lots},
		{"node import after an import equals", "tools/a.ts", nil, "import path = require('path');\nimport fs from 'node:fs';\n" + lots},
		{"destructured require", "tools/a.js", nil, "const { readFile, writeFile: write } = require('node:fs');\n" + lots},
		{"array destructured require", "tools/a.js", nil, "var [first] = require('node:fs');\n" + lots},
		{"require of a member", "tools/a.js", nil, "let readFile = require('node:fs').promises.readFile;\n" + lots},
		{"require of an indexed member", "tools/a.js", nil, "const readFile = require('node:fs')['readFile'];\n" + lots},
		{"second require of a declaration", "tools/a.js", nil, "const path = require('path'), fs = require('node:fs');\n" + lots},
		{"node require after a builtin one", "tools/a.js", nil, "const path = require('path');\nconst fs = require('node:fs');\n" + lots},
		{"bare require", "lib/price.js", nil, "require('server-only');\n" + lots},
		{"node require after a bare one", "tools/a.js", nil, "require('dotenv/config');\nconst fs = require('node:fs');\n" + lots},
		{"type star import without a space", "src/lots.ts", []int{4}, "import type*as pg from 'pg';\n" + lots},
		{"node import below code", "src/lots.ts", []int{5}, "const fee = 0.05;\nimport fs from 'node:fs';\n" + lots},
		{"node import below a type", "src/lots.ts", []int{5}, "type Fee = number;\nimport fs from 'node:fs';\n" + lots},
		{"node import below a dynamic import", "src/lots.ts", []int{5}, "import('./polyfills');\nimport fs from 'node:fs';\n" + lots},
		{"require inside a function", "src/lots.js", []int{4}, "export function load() { return require('node:fs'); }\n" + lots},
		{"require in a ternary", "src/lots.js", []int{4}, "const db = process.env.PG ? require('pg') : null;\n" + lots},
		{"require with a trailing expression", "src/lots.js", []int{4}, "const db = require('pg') || null;\n" + lots},
		{"require of a member call", "src/lots.js", []int{5}, "require('dotenv').config();\nconst fs = require('node:fs');\n" + lots},
		{"require with a template hole", "src/lots.js", []int{4}, "const db = require(`${'pg'}`);\n" + lots},
		{"nested destructured require", "src/lots.js", []int{4}, "const { promises: { readFile } } = require('node:fs');\n" + lots},
		{"private method named require", "src/lots.ts", []int{7}, "class Box {\n  #require(name: string) { return name; }\n  boot() { return this.#require('express'); }\n}\n" + lots},
		{"import snippet in a template below a regex", "src/docs.ts", []int{3}, lots + "export const fence = (s: string) => /`/.test(s);\nexport const sample = `\nimport fs from 'node:fs';\n`;\n"},
		// After type any blank may come; type is a modifier when a name
		// follows it, save in "type as x" (checked with tsc).
		{"type specifier after a tab", "src/lots.ts", []int{4}, "import {type\tRequest} from 'express';\n" + lots},
		{"type specifier over lines", "src/lots.ts", []int{7}, "import {\n  type\n  Request,\n} from 'express';\n" + lots},
		{"type specifier over CRLF lines", "src/lots.ts", []int{7}, "import {\r\n  type\r\n  Request,\r\n} from 'express';\r\n" + lots},
		{"value named type", "tools/a.ts", nil, "import { type } from 'node:util';\n" + lots},
		{"value named type under another name", "tools/a.ts", nil, "import { type as kind } from 'node:util';\n" + lots},
		{"value named type under another name over lines", "tools/a.ts", nil, "import { type\n  as\n  kind } from 'node:util';\n" + lots},
		{"value named type under the name as", "tools/a.ts", nil, "import { type as as } from 'node:util';\n" + lots},
		{"type named as", "src/lots.ts", []int{4}, "import { type as } from 'node:util';\n" + lots},
		{"type named as under another name", "src/lots.ts", []int{4}, "import { type as as x } from 'node:util';\n" + lots},
		{"type named as under the name as", "src/lots.ts", []int{4}, "import { type as as as } from 'node:util';\n" + lots},
		{"type and value specifiers with tabs", "tools/a.ts", nil, "import {type\tStats,\treadFileSync} from 'node:fs';\n" + lots},
		{"default and type specifiers", "tools/a.ts", nil, "import fs,{type Stats} from 'node:fs';\n" + lots},
		{"default import named like type", "server/lots.ts", nil, "import typeDefs from 'express';\n" + lots},
		// A string is a directive only as a whole statement of the prologue.
		{"use server in an expression", "lib/cart.ts", []int{4}, "'use server' + location.hash;\n" + lots},
		{"use server with a member", "lib/cart.ts", []int{4}, "'use server'.split(' ');\n" + lots},
		{"use server continued on the next line", "lib/cart.ts", []int{5}, "'use server'\n  .split(' ');\n" + lots},
		{"use server without a semicolon", "app/actions.ts", nil, "'use server'\n" + lots},
		{"use server with CRLF and no semicolon", "app/actions.ts", nil, "'use server'\r\n" + lots},
		{"use server in quotes of two kinds", "lib/cart.ts", []int{4}, "'use server\";'\n" + lots},
		{"use server before a semicolon on the next line", "lib/cart.ts", []int{5}, "'use server'\n;\n" + lots},
		{"use server before a string expression", "lib/cart.ts", []int{5}, "'use server'\n'a' + x;\n" + lots},
		{"node require below a header require", "src/lib/cart.ts", []int{4}, "const helpers = require('./helpers');\n" + lots + "export function save() { if (typeof window === 'undefined') require('node:fs'); }\n"},
		{"use server before a tab", "app/actions.ts", nil, "'use server'\t;\n" + lots},
		{"use server continued after a CRLF line", "lib/cart.ts", []int{5}, "'use server'\r\n  .split(' ');\r\n" + lots},
		{"use server before a comment", "app/actions.ts", nil, "'use server' // actions\n" + lots},
		{"use server beside use strict on a line", "app/actions.ts", nil, "'use strict'; 'use server';\n" + lots},
		{"use server after an expression", "lib/cart.ts", []int{5}, "'use strict' + x;\n'use server';\n" + lots},
		{"node import after two directives", "tools/a.ts", nil, "'use strict';\n'use client';\nimport fs from 'node:fs';\n" + lots},
		{"string after an import", "tools/a.ts", []int{6}, "import a from './a';\n'use client';\nimport fs from 'node:fs';\n" + lots},
		{"expression string before a node import", "tools/a.ts", []int{5}, "'use strict' + x;\nimport fs from 'node:fs';\n" + lots},
		{"use server", "app/actions.ts", nil, "'use server';\n" + lots},
		{"use server after use strict", "app/actions.ts", nil, "'use strict';\n'use server';\n" + lots},
		{"use server after a byte order mark", "app/actions.ts", nil, "\ufeff'use server';\n" + lots},
		{"byte order mark inside the prologue", "app/actions.ts", []int{5}, "'use strict';\n\ufeff'use server';\n" + lots},
		{"byte order mark after a blank line", "app/actions.ts", []int{5}, "\n\ufeff'use server';\n" + lots},
		{"use server below a statement", "app/actions.ts", []int{5}, "const a = 1;\n'use server';\n" + lots},
		// A node global is not a sign: a browser build defines process and
		// friends too.
		{"node global", "tools/a.ts", []int{4}, "const dir = __dirname;\n" + lots},
		// A file with JSX is a component: no sign silences it.
		{"shebang beside JSX", "bin/cli.tsx", []int{3}, "#!/usr/bin/env node\n" + cart},
		{"node import beside JSX", "app/cart/page.tsx", []int{3}, "import fs from 'node:fs';\n" + cart},
		{"server package beside self-closing JSX", "app/cart/page.tsx", []int{2}, "import { headers } from 'next/headers';\nexport const total = (items: { amount: string }[]) => items.reduce((sum, i) => sum + parseFloat(i.amount), 0);\nexport const Icon = () => <img src='cart.svg' />;\n"},
		{"use server beside JSX", "app/cart/page.tsx", []int{3}, "'use server';\n" + cart},
		// A .tsx or .jsx file is a component file even without a tag; in any
		// other file a tag is read wide, spaces and all.
		{"tsx file without a tag", "src/lots.tsx", []int{4}, "import fs from 'node:fs';\n" + lots},
		{"jsx file without a tag", "src/lots.jsx", []int{4}, "import fs from 'node:fs';\n" + lots},
		{"closing tag with a space", "src/view.js", []int{4}, "import fs from 'node:fs';\n" + lots + "export const tag = '</ p>';\n"},
		{"closing tag of an underscore component", "src/view.js", []int{4}, "import fs from 'node:fs';\n" + lots + "export const tag = '</_Row>';\n"},
		{"closing tag of a dollar component", "src/view.js", []int{4}, "import fs from 'node:fs';\n" + lots + "export const tag = '</$Row>';\n"},
		{"self-closing tag with a space", "src/view.js", []int{4}, "import fs from 'node:fs';\n" + lots + "export const tag = '<br / >';\n"},
		{"less-than before a number", "tools/a.ts", nil, "import fs from 'node:fs';\n" + lots + "export const small = revenue </* limit */ 10;\n"},
		{"type arguments", "tools/a.ts", nil, "import fs from 'node:fs';\n" + lots + "export const all: Promise<Array<Lot>> = Promise.resolve(lots);\n"},
		// JSX is looked for in the raw text: an apostrophe or a // in the text
		// of a tag is not a string or a comment.
		{"apostrophe in the text of a tag", "pages/total.tsx", []int{3}, `import { readFile } from 'node:fs/promises';
export default function Total({ items }: { items: { amount: string }[] }) {
  const total = items.reduce((sum, i) => sum + parseFloat(i.amount), 0);
  return <p>You'll pay {total}</p>;
}
`},
		{"url in the text of a tag", "pages/total.tsx", []int{3}, `import { readFile } from 'node:fs/promises';
export default function Total({ items }: { items: { amount: string }[] }) {
  const total = items.reduce((sum, i) => sum + parseFloat(i.amount), 0);
  return <p>{total} - see https://shop.example/terms</p>;
}
`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, serverCodeLines(t, map[string]string{tt.path: tt.source}, tt.path))
		})
	}
}

// TestFrontendMoneyArithmeticDirectiveContinued: a string is a directive only
// before a word that always starts a statement or another directive; before
// anything else it may go on with the expression, so it is none.
func TestFrontendMoneyArithmeticDirectiveContinued(t *testing.T) {
	const lots = `type Lot = { price: number; count: number };
const lots = [] as Lot[];
export const revenue = lots.reduce((sum, lot) => sum + lot.price * lot.count * 1.05, 0);
`
	for _, next := range []string{".at(0);", ", 1;", "? 1 : 2;", ": 1;", "+ 1;", "- 1;", "* 1;", "/ 1;", "% 1;",
		"== 1;", "< 1;", "> 1;", "&& 1;", "|| 1;", "^ 1;", "(1);", "[0];", "`x`;",
		"!== x;", "in x;", "instanceof X;", "++x;", "foo();", "async () => 1;", "typeof x;", "'a' + x;"} {
		t.Run(next, func(t *testing.T) {
			source := "'use server'\n" + next + "\n" + lots
			assert.Equal(t, []int{5}, serverCodeLines(t, map[string]string{"app/actions.ts": source}, "app/actions.ts"))
		})
	}
}

// TestFrontendMoneyArithmeticDirectiveStatements: a string before a word that
// always starts a statement is a directive.
func TestFrontendMoneyArithmeticDirectiveStatements(t *testing.T) {
	const lots = `type Lot = { price: number; count: number };
const lots = [] as Lot[];
export const revenue = lots.reduce((sum, lot) => sum + lot.price * lot.count * 1.05, 0);
`
	for _, next := range []string{"import a from './a';", "export const a = 1;", "const a = 1;", "let a = 1;",
		"var a = 1;", "function f() {}", "async function f() {}", "async\n  function f() {}", "class A {}",
		"type A = number;", "interface A {}", "declare const a: number;", "enum A { B }", "'use strict';",
		"\timport a from './a';", "\r\nimport a from './a';", "/* note */ import a from './a';"} {
		t.Run(next, func(t *testing.T) {
			source := "'use server'\n" + next + "\n" + lots
			assert.Nil(t, serverCodeLines(t, map[string]string{"app/actions.ts": source}, "app/actions.ts"))
		})
	}
}

// TestFrontendMoneyArithmeticDirectiveSemicolon: a string with a semicolon
// after it on its line is a whole statement, so it is a directive whatever
// follows it, a directive on the same line too.
func TestFrontendMoneyArithmeticDirectiveSemicolon(t *testing.T) {
	const lots = `type Lot = { price: number; count: number };
const lots = [] as Lot[];
export const revenue = lots.reduce((sum, lot) => sum + lot.price * lot.count * 1.05, 0);
`
	for _, head := range []string{"'use server';\n(globalThis as any).ready = true;\n", "'use server'; ready();\n",
		"'use strict';'use server';\n", "'use strict';'use server';\nready();\n"} {
		t.Run(head, func(t *testing.T) {
			assert.Nil(t, serverCodeLines(t, map[string]string{"app/actions.ts": head + lots}, "app/actions.ts"))
		})
	}
}

// TestFrontendMoneyArithmeticNextRoutes: an API route counts as server code
// only when the directory that holds its pages/api or app (or their src) has a
// package.json that depends on next.
func TestFrontendMoneyArithmeticNextRoutes(t *testing.T) {
	const lots = `type Lot = { price: number; count: number };
const lots = [] as Lot[];
export const revenue = lots.reduce((sum, lot) => sum + lot.price * lot.count * 1.05, 0);
`
	const plain = `{"dependencies": {"react": "^18.3.1"}}`
	const devNext = `{"devDependencies": {"next": "14.2.5"}}`
	tests := []struct {
		name, path string
		packages   map[string]string // directory -> package.json
		want       []int
	}{
		{"pages api", "pages/api/total.ts", map[string]string{"": nextPackage}, nil},
		{"src pages api", "src/pages/api/cart/sum.ts", map[string]string{"": nextPackage}, nil},
		{"route handler", "app/api/total/route.ts", map[string]string{"": nextPackage}, nil},
		{"route handler at the app root", "app/route.js", map[string]string{"": nextPackage}, nil},
		{"src app route handler", "src/app/cart/route.ts", map[string]string{"": nextPackage}, nil},
		// The routes are pages/api and app of the directory with the
		// package.json, or of its src; deeper ones belong to no route.
		{"pages api inside a feature folder", "src/features/pages/api/cart.ts", map[string]string{"": nextPackage}, []int{3}},
		{"app inside a library folder", "src/lib/app/route.ts", map[string]string{"": nextPackage}, []int{3}},
		{"sibling folder whose name ends with app", "webapp/route.ts", map[string]string{"web": nextPackage}, []int{3}},
		{"next as a dev dependency", "pages/api/total.ts", map[string]string{"": devNext}, nil},
		{"app of a monorepo", "web/pages/api/total.ts", map[string]string{"": plain, "web": nextPackage}, nil},
		{"pages api without next", "pages/api/total.ts", map[string]string{"": plain}, []int{3}},
		{"pages api without a package.json", "pages/api/total.ts", nil, []int{3}},
		{"broken package.json", "pages/api/total.ts", map[string]string{"": `{"dependencies": {"next": `}, []int{3}},
		{"next of null", "pages/api/total.ts", map[string]string{"": `{"dependencies": {"next": null}}`}, []int{3}},
		{"dev next of null", "pages/api/total.ts", map[string]string{"": `{"devDependencies": {"next": null}}`}, []int{3}},
		{"package.json of the route directory without next", "web/pages/api/total.ts", map[string]string{"": nextPackage, "web": plain}, []int{3}},
		{"page beside the api", "pages/total.ts", map[string]string{"": nextPackage}, []int{3}},
		{"route outside app", "src/lib/route.ts", map[string]string{"": nextPackage}, []int{3}},
		// The route is relative to the nearest package.json, which must
		// depend on next.
		{"route in a workspace without next under a next root", "app/mobile/src/navigation/route.ts", map[string]string{"": nextPackage, "app/mobile": plain}, []int{3}},
		{"route below a nested package without next", "src/app/widget/lib/route.js", map[string]string{"": nextPackage, "src/app/widget": plain}, []int{3}},
		{"api route of a next workspace in a folder named app", "app/web/app/api/cart/route.ts", map[string]string{"": `{"private": true}`, "app/web": nextPackage}, nil},
		{"pages api of a next workspace in a folder named pages", "pages/web/pages/api/cart.ts", map[string]string{"": `{"private": true}`, "pages/web": nextPackage}, nil},
		{"route beside its own package.json", "app/route.ts", map[string]string{"": nextPackage, "app": plain}, []int{3}},
		{"route of a nested next package", "apps/shop/src/app/api/cart/route.ts", map[string]string{"apps/shop": nextPackage}, nil},
		{"route component", "app/api/total/route.tsx", map[string]string{"": nextPackage}, []int{3}},
		{"api outside pages", "src/api/total.ts", map[string]string{"": nextPackage}, []int{3}},
		{"directory named like pages", "src/subpages/api/total.ts", map[string]string{"": nextPackage}, []int{3}},
		{"directory named like app", "src/webapp/api/route.ts", map[string]string{"": nextPackage}, []int{3}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			files := map[string]string{tt.path: lots}
			for dir, content := range tt.packages {
				files[filepath.Join(dir, "package.json")] = content
			}
			assert.Equal(t, tt.want, serverCodeLines(t, files, tt.path))
		})
	}
}

// TestFrontendMoneyArithmeticNextRoutesInProject: the package.json that tells
// a Next.js project is the one of the route directory, inside the project.
func TestFrontendMoneyArithmeticNextRoutesInProject(t *testing.T) {
	const lots = `type Lot = { price: number; count: number };
const lots = [] as Lot[];
export const revenue = lots.reduce((sum, lot) => sum + lot.price * lot.count * 1.05, 0);
`
	outer := t.TempDir()
	root := filepath.Join(outer, "project")
	path := filepath.Join(root, "pages", "api", "total.ts")
	require.NoError(t, os.MkdirAll(filepath.Dir(path), 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(outer, "package.json"), []byte(nextPackage), 0o644))
	require.NoError(t, os.WriteFile(path, []byte(lots), 0o644))
	ctx, err := core.NewFileContextChecked(path, root, []byte(lots), core.DefaultConfig())
	require.NoError(t, err)
	assert.Equal(t, []int{3}, rulestest.ViolationLines(NewFrontendMoneyArithmeticRule().AnalyzeFile(ctx)))
}

// TestFrontendMoneyArithmeticFlowTypeof: Flow's "import typeof" imports only
// a type, as "import type" does, so it is no sign of server code.
func TestFrontendMoneyArithmeticFlowTypeof(t *testing.T) {
	const lots = `type Lot = { price: number; count: number };
const lots = [] as Lot[];
export const revenue = lots.reduce((sum, lot) => sum + lot.price * lot.count * 1.05, 0);
`
	tests := []struct {
		name, header string
		want         []int
	}{
		{"typeof default", "import typeof FS from 'node:fs'\n", []int{4}},
		{"typeof named", "import typeof { readFile } from 'node:fs'\n", []int{4}},
		{"typeof two named", "import typeof { readFile, writeFile } from 'node:fs'\n", []int{4}},
		{"typeof specifier", "import { typeof readFile } from 'node:fs'\n", []int{4}},
		{"typeof specifier renamed", "import { typeof readFile as read } from 'node:fs'\n", []int{4}},
		{"typeof and value specifiers", "import { typeof readFile, writeFile } from 'node:fs'\n", nil},
		{"default named like typeof", "import typeofFS from 'node:fs'\n", nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, serverCodeLines(t, map[string]string{"src/lib/cart.ts": tt.header + lots}, "src/lib/cart.ts"))
		})
	}
}

// TestFrontendMoneyArithmeticNextShadowedSrc: Next.js reads pages (app) of
// the package directory and ignores src/pages (src/app) when both are there,
// so a file in the ignored one is no route.
func TestFrontendMoneyArithmeticNextShadowedSrc(t *testing.T) {
	const lots = `type Lot = { price: number; count: number };
const lots = [] as Lot[];
export const revenue = lots.reduce((sum, lot) => sum + lot.price * lot.count * 1.05, 0);
`
	const page = "export default function Home() {\n  return <main />;\n}\n"
	tests := []struct {
		name, path string
		files      map[string]string // other files of the project by path
		want       []int
	}{
		{"src pages api under root pages", "src/pages/api/sum.ts", map[string]string{"package.json": nextPackage, "pages/index.tsx": page}, []int{3}},
		{"src app route under root app", "src/app/api/sum/route.ts", map[string]string{"package.json": nextPackage, "app/page.tsx": page}, []int{3}},
		{"src pages api under root app", "src/pages/api/sum.ts", map[string]string{"package.json": nextPackage, "app/page.tsx": page}, nil},
		{"src app route under root pages", "src/app/api/sum/route.ts", map[string]string{"package.json": nextPackage, "pages/index.tsx": page}, nil},
		{"root pages api beside src pages", "pages/api/sum.ts", map[string]string{"package.json": nextPackage, "src/pages/index.tsx": page}, nil},
		{"src pages api of a workspace under its pages", "web/src/pages/api/sum.ts", map[string]string{"web/package.json": nextPackage, "web/pages/index.tsx": page}, []int{3}},
		{"src app route of a workspace under its app", "apps/web/src/app/api/x/route.ts", map[string]string{"apps/web/package.json": nextPackage, "apps/web/app/page.tsx": page}, []int{3}},
		{"src pages api under a file named pages", "apps/web/src/pages/api/x.ts", map[string]string{"apps/web/package.json": nextPackage, "apps/web/pages": ""}, []int{3}},
		{"src app route under a file named app", "src/app/api/route.ts", map[string]string{"package.json": nextPackage, "app": ""}, []int{3}},
		{"src pages api of a workspace under pages of the project", "web/src/pages/api/sum.ts", map[string]string{"web/package.json": nextPackage, "pages/index.tsx": page}, nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			files := map[string]string{tt.path: lots}
			maps.Copy(files, tt.files)
			assert.Equal(t, tt.want, serverCodeLines(t, files, tt.path))
		})
	}
}

// TestFrontendMoneyArithmeticOddLineEnds: a line comment ends at a line or
// paragraph separator and at a carriage return without a line feed, while
// the masking of comments runs it to the line feed. Anywhere in the file,
// such a line end leaves the header and the prologue without a sign, as the
// base reads them; CRLF line ends change nothing.
func TestFrontendMoneyArithmeticOddLineEnds(t *testing.T) {
	const lots = `type Lot = { price: number; count: number };
const lots = [] as Lot[];
export const revenue = lots.reduce((sum, lot) => sum + lot.price * lot.count * 1.05, 0);
`
	tests := []struct {
		name, source string
		want         []int
	}{
		{"import text in a template after a separator", "import { a } from './a' // note\u2028const tpl = `\nimport fs from 'node:fs'\n`\n" + lots, []int{6}},
		{"import text in a template after a paragraph separator", "import { a } from './a' // note\u2029const tpl = `\nimport fs from 'node:fs'\n`\n" + lots, []int{6}},
		{"import text in a template after a carriage return", "import { a } from './a' // note\rconst tpl = `\nimport fs from 'node:fs'\n`\n" + lots, []int{6}},
		{"directive text in a template after a separator", "// note\u2028const tpl = `\n'use server'\nexport const a = 1\n`\n" + lots, []int{7}},
		{"directive text in a template after a carriage return", "// note\rconst tpl = `\n'use server'\nexport const a = 1\n`\n" + lots, []int{7}},
		{"crlf line ends", "import fs from 'node:fs'\r\n" + strings.ReplaceAll(lots, "\n", "\r\n"), nil},
		{"separator in a string below the header", "import fs from 'node:fs'\nconst sep = '\u2028'\n" + lots, []int{5}},
		{"separator in a comment after the import", "import fs from 'node:fs' // a\u2028b\n" + lots, []int{4}},
		{"directive and a separator in a string below the header", "'use server';\nexport const sep = '\u2028'\n" + lots, []int{5}},
		{"separator where the header ends", "'use server';\n\u2028ready();\n" + lots, []int{5}},
		{"carriage return at the file end", "import fs from 'node:fs'\n" + lots + "\r", []int{4}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, serverCodeLines(t, map[string]string{"src/lib/lots.ts": tt.source}, "src/lib/lots.ts"))
		})
	}
}

// TestFrontendMoneyArithmeticHeaderLiterals: a header statement holds no
// expression, so the masking has no code there to read wrong. A template with
// a ${…} substitution may hold code, so it ends the header; a template
// without one, and ${ in a comment, do not. Import attributes hold keys and
// strings only.
func TestFrontendMoneyArithmeticHeaderLiterals(t *testing.T) {
	const lots = `type Lot = { price: number; count: number };
const lots = [] as Lot[];
export const revenue = lots.reduce((sum, lot) => sum + lot.price * lot.count * 1.05, 0);
`
	tests := []struct {
		name, header string
		want         []int
	}{
		{"template module", "const fs = require(`node:fs`)\n", nil},
		{"template module before the sign", "const a = require(`./a`)\nconst fs = require('node:fs')\n", nil},
		{"substitution in a require", "const a = require(`./a${1}`)\nconst fs = require('node:fs')\n", []int{5}},
		{"substitution in a member", "const a = require('./a')[`b${1}`]\nconst fs = require('node:fs')\n", []int{5}},
		{"substitution in an import", "import a from `./a${1}`\nimport fs from 'node:fs'\n", []int{5}},
		{"substitution in an attribute", "import p from './p.json' with { type: `j${x}` }\nimport fs from 'node:fs'\n", []int{5}},
		{"substitution below the header", "import fs from 'node:fs'\nconst label = `lot ${1}`\n", nil},
		{"substitution text in a quoted string", "const a = require('./a${b}')\nconst fs = require('node:fs')\n", nil},
		{"substitution text in a double quoted member", "const a = require('./a')[\"b${1}\"]\nconst fs = require('node:fs')\n", nil},
		{"escaped substitution in a template", "const a = require(`./a\\${b}`)\nconst fs = require('node:fs')\n", nil},
		{"substitution text in a comment of the sign", "import fs from 'node:fs' // see ${x}\n", nil},
		{"substitution text in a comment before the sign", "import a from './a' // see ${x}\nimport fs from 'node:fs'\n", nil},
		{"attributes with two keys", "import p from './p.json' with { type: 'json', mode: 'x' }\nimport fs from 'node:fs'\n", nil},
		{"attribute with a string key", "import p from './p.json' with { \"type\": \"json\" }\nimport fs from 'node:fs'\n", nil},
		{"attribute with an expression", "import p from './p.json' with { type: 'json' + x }\nimport fs from 'node:fs'\n", []int{5}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, serverCodeLines(t, map[string]string{"src/lib/lots.ts": tt.header + lots}, "src/lib/lots.ts"))
		})
	}
}

// TestFrontendMoneyArithmeticHeaderKeywords: import and export are keywords
// of the header only as whole words. A name that starts with them, followed
// by "from" and a string on the next lines, is an expression statement of a
// browser file; minified code glues the keyword to a brace, a star or a
// quote and stays a header.
func TestFrontendMoneyArithmeticHeaderKeywords(t *testing.T) {
	const lots = `type Lot = { price: number; count: number };
const lots = [] as Lot[];
export const revenue = lots.reduce((sum, lot) => sum + lot.price * lot.count * 1.05, 0);
`
	tests := []struct {
		name, header string
		want         []int
	}{
		{"name that starts with import", "importPrices\nfrom\n'node:fs'\n", []int{6}},
		{"product of a name that starts with import", "importRate * from\n'pg'\n", []int{5}},
		{"sequence of a name that starts with import", "imports, from\n'express'\n", []int{5}},
		{"name import with a dollar", "import$\nfrom\n'node:fs'\n", []int{6}},
		{"name import with a non-ASCII letter", "importΔ\nfrom\n'node:fs'\n", []int{6}},
		{"minified import with braces", "import{readFileSync}from\"node:fs\";", nil},
		{"minified namespace import", "import*as fs from\"node:fs\";", nil},
		{"minified import for side effects", "import\"node:fs\";", nil},
		{"name that starts with export", "exporttype * from\n'./a'\nimport fs from 'node:fs'\n", []int{6}},
		{"minified re-export of all", "export*from\"./a\";import*as pg from\"pg\";", nil},
		{"minified re-export with braces", "export{a}from\"./a\";import{readFileSync}from\"node:fs\";", nil},
		{"minified type re-export", "export type{A}from\"./a\";import fs from\"node:fs\";", nil},
		{"division after a require", "const a = require('./a') /\n  require('express')\n", []int{5}},
		{"array destructuring with a default", "const [a = 1] = require('./a')\nconst fs = require('node:fs')\n", []int{5}},
		{"array destructuring with a rest", "const [...a] = require('./a')\nconst fs = require('node:fs')\n", []int{5}},
		{"member of a dynamic import, then from and a string", "import(x).y\nfrom\n'pg'\n", []int{6}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, serverCodeLines(t, map[string]string{"src/lib/lots.ts": tt.header + lots}, "src/lib/lots.ts"))
		})
	}
}

// TestFrontendMoneyArithmeticImportEqualsAndAttributes: in "import x =
// require(…)" only the word type before the name makes the import one of
// types, not a name that starts with type. Import attributes after a line
// feed continue the import only with the reserved word with: assert there
// is a name that starts a statement of its own, and the header ends.
func TestFrontendMoneyArithmeticImportEqualsAndAttributes(t *testing.T) {
	const lots = `type Lot = { price: number; count: number };
const lots = [] as Lot[];
export const revenue = lots.reduce((sum, lot) => sum + lot.price * lot.count * 1.05, 0);
`
	tests := []struct {
		name, header string
		want         []int
	}{
		{"import equals of a name that starts with type", "import types = require('node:fs')\n", nil},
		{"exported import equals of a name that starts with type", "export import typeorm = require('pg')\n", nil},
		{"import equals of types", "import type Fs = require('node:fs')\n", []int{4}},
		{"minified import equals", "import fs=require('pg')\n", nil},
		{"assignment to a name that starts with import", "importPrices = require('./a')\nimport fs from 'node:fs'\n", []int{5}},
		{"assert on the next line, then a require", "import assert from './a'\nassert\n{ type: 'json' }\nconst fs = require('node:fs')\n", []int{7}},
		{"assert on the next line, then an import", "import assert from './a'\nassert\n{ type: 'json' }\nimport { Pool } from 'pg'\n", []int{7}},
		{"assert on the line of the import", "import p from './p.json' assert { type: 'json' }\nimport fs from 'node:fs'\n", nil},
		{"assert after a tab", "import p from './p.json'\tassert { type: 'json' }\nimport fs from 'node:fs'\n", nil},
		{"with on the next line", "import p from './p.json'\nwith\n{ type: 'json' }\nimport fs from 'node:fs'\n", nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, serverCodeLines(t, map[string]string{"src/lib/lots.ts": tt.header + lots}, "src/lib/lots.ts"))
		})
	}
}

// TestFrontendMoneyArithmeticLongPrologue: whether a string without a
// semicolon is a directive depends on the strings after it, yet a prologue is
// read in time linear in its length. Read string by string, each deciding by
// the ones after it, a prologue of n strings takes n²/2 regexp matches, each
// allocating its result: the allocation count tells the two apart.
func TestFrontendMoneyArithmeticLongPrologue(t *testing.T) {
	const lines = 2000
	const lots = `type Lot = { price: number; count: number };
const lots = [] as Lot[];
export const revenue = lots.reduce((sum, lot) => sum + lot.price * lot.count * 1.05, 0);
`
	source := strings.Repeat("'directive'\n", lines) + lots
	root := t.TempDir()
	path := filepath.Join(root, "src", "lots.ts")
	ctx, err := core.NewFileContextChecked(path, root, []byte(source), core.DefaultConfig())
	require.NoError(t, err)
	f := patternkit.NewJSFlat(ctx)
	allocs := testing.AllocsPerRun(1, func() { serverFile(ctx, f) })
	assert.Less(t, allocs, float64(10*lines))
	assert.Equal(t, []int{lines + 3}, rulestest.ViolationLines(NewFrontendMoneyArithmeticRule().AnalyzeFile(ctx)))
}
