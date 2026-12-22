// Writes the HTML reference to docs/ (gitignored) and the Mintlify artifact,
// which is committed for the docs content pipeline to pick up.
//
// The root `npm run docs` also loads this file for the merged monorepo site, so
// don't set `name`: it would rename the package and break the root navigationLinks.
module.exports = {
  entryPoints: ['./src/index.ts'],
  entryPointStrategy: 'resolve',
  tsconfig: './tsconfig.docs.json',

  out: './docs/',
  json: './mintlify/auth0-fastify-api.json',
  readme: './README.md',
  cleanOutputDir: true,

  excludePrivate: true,
  excludeProtected: true,
  excludeInternal: true,
  // Only TypeScript's own lib types and @types are external. Types re-exported
  // from `@auth0/*` packages are part of this SDK's public API and stay in.
  excludeExternals: true,
  externalPattern: [
    '**/node_modules/typescript/**',
    '**/node_modules/@types/**'
  ],

  categorizeByGroup: false,
  categoryOrder: [
    'Getting Started',
    'Configuration',
    'Token Verification',
    'Token Exchange',
    'Utilities',
    'Errors',
    '*',
    'Other'
  ],
  defaultCategory: 'Other',
  navigation: {
    includeCategories: true,
    includeGroups: false
  },
  sort: ['kind', 'alphabetical'],

  // Keeps source links stable so regenerating only diffs changed symbols.
  gitRevision: 'main',
  hideGenerator: true,
  searchInComments: true
};
