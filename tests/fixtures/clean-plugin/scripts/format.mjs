import fs from 'node:fs';

export function normalizeBullets(inputPath) {
  const text = fs.readFileSync(inputPath, 'utf8');
  return text
    .split(/\r?\n/)
    .map((line) => line.replace(/^\s*\*\s+/, '- '))
    .join('\n');
}
