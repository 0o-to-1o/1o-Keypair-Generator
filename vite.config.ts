import { defineConfig, type Plugin, type ResolvedConfig } from 'vite';
import aurelia from '@aurelia/vite-plugin';
import { rmSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { dirname, join, resolve } from 'node:path';

const root = dirname(fileURLToPath(import.meta.url));

/**
 * `public/downloads` holds the **published** builds — it is output, never input.
 *
 * Vite copies `public/` into `dist/`, and Tauri embeds `dist/` into the binary, so without this the
 * app would grow by every release it ever published (measured in 0o-frontend: 29.9 MB → 152 MB
 * binary). Served from the folder (or a static host), not from inside the app.
 */
/**
 * Dev-only stand-in for a paymail lookup. Paymail hosts send no CORS header, so the page cannot
 * read them; this answers `/paymail-proxy?url=https://…` from the dev server. `enforce: 'pre'`
 * keeps Vite's HTML fallback from swallowing the address, and the request is ended here so the
 * rest of the stack never sees it.
 */
function paymailProxy(): Plugin {
  return {
    name: 'kg:paymail-proxy',
    apply: 'serve',
    enforce: 'pre',
    configureServer(server) {
      // Mounted at its own path, so every other request keeps flowing. A handler on `/` that
      // forgets to call `next()` stalls the whole dev server (measured).
      server.middlewares.use('/paymail-proxy', (request, response) => {
        const address = request.url ?? '';
        const target = new URL(address, 'http://localhost').searchParams.get('url') ?? '';
        let parsed: URL;
        try {
          parsed = new URL(target);
        } catch {
          response.statusCode = 400;
          response.end('bad url');
          return;
        }
        if (parsed.protocol !== 'https:') {
          response.statusCode = 400;
          response.end('https only');
          return;
        }
        fetch(parsed)
          .then(async result => {
            response.statusCode = result.status;
            response.setHeader('content-type', 'application/json');
            response.end(await result.text());
          })
          .catch(() => {
            response.statusCode = 502;
            response.end('lookup failed');
          });
      });
    },
  };
}

function stripPublishedDownloads(): Plugin {
  let outDir = join(root, 'dist');
  return {
    name: 'kg:strip-published-downloads',
    apply: 'build',
    configResolved(config: ResolvedConfig) {
      outDir = resolve(root, config.build.outDir);
    },
    writeBundle() {
      const target = join(outDir, 'downloads');
      rmSync(target, { recursive: true, force: true });
      console.log(`[build] downloads are not bundled (${target.replace(`${root}\\`, '').replace(`${root}/`, '')})`);
    },
  };
}

// Aurelia 2 + Vite. `base: './'` matters: Tauri serves the built assets from a custom
// protocol, so absolute `/assets/...` URLs would not resolve.
export default defineConfig({
  root,
  base: './',
  plugins: [aurelia(), paymailProxy(), stripPublishedDownloads()],
  resolve: {
    alias: {
      // Templates use `<import from="src/...">`, like the 0o frontend does.
      src: resolve(root, 'src'),
    },
  },
  server: {
    port: 8094,
    // Tauri points at this exact port; silently moving to 8095 would break `tauri dev`.
    strictPort: true,
    // No watcher on the build output — a rebuild of the shell must not restart the dev server.
    watch: { ignored: ['**/src-tauri/**', '**/target/**', '**/dist/**'] },
  },
  build: {
    outDir: 'dist',
    emptyOutDir: true,
    // Tauri WebViews are modern (WebView2 / WebKitGTK 2.40+ / Android System WebView).
    target: 'es2022',
    sourcemap: false,
  },
});
