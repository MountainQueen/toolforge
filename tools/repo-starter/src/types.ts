export type TemplateId = 'node-ts' | 'go-cli' | 'python-cli' | 'dotnet-cli' | 'rust-cli';
export type LicenseId = 'mit' | 'apache-2.0';

export interface ScaffoldOptions {
  name: string;
  template: TemplateId;
  outDir: string;
  author: string;
  description: string;
  license: LicenseId;
  includeDocker: boolean;
  gitInit: boolean;
  dryRun: boolean;
}

export interface GeneratedFile {
  relativePath: string;
  content: string;
}

export interface ScaffoldResult {
  targetDir: string;
  template: TemplateId;
  files: string[];
  gitInitialized: boolean;
  dryRun: boolean;
}

export interface TemplateMetadata {
  id: TemplateId;
  name: string;
  stack: string;
  description: string;
}
