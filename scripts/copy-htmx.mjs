import { copyFile } from 'node:fs/promises';

await copyFile('node_modules/htmx.org/dist/htmx.min.js', 'web/static/htmx.min.js');
