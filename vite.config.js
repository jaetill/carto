import { defineConfig } from 'vite';
import { resolve } from 'path';
import { fileURLToPath } from 'url';
import tailwindcss from '@tailwindcss/vite';
import { viteSingleFile } from 'vite-plugin-singlefile';

const __dirname = fileURLToPath(new URL('.', import.meta.url));

// Two builds (see ADR-0002):
//   • default            → server-backed app (HTTP adapter → local carto API)
//   • --mode standalone  → offline single-file build (localStorage adapter)
export default defineConfig(({ mode }) => {
  const isStandalone = mode === 'standalone';

  return {
    plugins: [
      tailwindcss(),
      ...(isStandalone ? [viteSingleFile()] : []),
    ],

    base: isStandalone ? './' : '/',

    // Scan artifacts (nmap -oX/-oA, etc.) land in the working dir while you use
    // the console. Don't let the dev server full-reload the page when they appear.
    server: {
      watch: {
        ignored: ['**/*.xml', '**/*.nmap', '**/*.gnmap', '**/scans/**'],
      },
    },

    define: isStandalone
      ? { 'import.meta.env.VITE_LOCAL_MODE': 'true' }
      : {},

    resolve: {
      alias: [
        {
          // @carto/api is the switchable storage adapter.
          // standalone: localStorage; default: local carto API over HTTP
          find: '@carto/api',
          replacement: isStandalone
            ? resolve(__dirname, 'src/js/data/adapters/local.js')
            : resolve(__dirname, 'src/js/data/adapters/http.js'),
        },
      ],
    },

    build: {
      outDir: isStandalone ? 'dist-local' : 'dist',
      rollupOptions: {
        input: isStandalone
          ? resolve(__dirname, 'index.local.html')
          : resolve(__dirname, 'index.html'),
      },
    },
  };
});
