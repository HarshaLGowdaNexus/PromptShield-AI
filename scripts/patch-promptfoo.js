const fs = require('fs');
const path = require('path');

const migrateFile = path.join(__dirname, '..', 'node_modules', 'promptfoo', 'dist', 'src', 'migrate.js');

if (fs.existsSync(migrateFile)) {
  let content = fs.readFileSync(migrateFile, 'utf8');
  const target = 'logger_1.default.error(`Error running database migrations: ${error}`);';
  const replacement = 'logger_1.default.debug(`[DB Migrate] Database migrations skipped: ${error}`);';
  
  if (content.includes(target)) {
    content = content.replace(target, replacement);
    fs.writeFileSync(migrateFile, content, 'utf8');
    console.log('[PromptShield Patch] Successfully patched promptfoo/dist/src/migrate.js for clean Node 24 execution.');
  } else {
    console.log('[PromptShield Patch] promptfoo/dist/src/migrate.js already patched or target not found.');
  }
} else {
  console.log('[PromptShield Patch] promptfoo not installed yet; skipping patch.');
}
