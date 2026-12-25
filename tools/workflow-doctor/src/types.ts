export type Severity = 'critical' | 'high' | 'medium' | 'low' | 'info';
export type RuleCategory = 'security' | 'performance' | 'reliability' | 'maintainability';

export interface WorkflowStep {
  name?: string;
  uses?: string;
  run?: string;
  with?: Record<string, string>;
  env?: Record<string, string>;
  line: number;
}

export interface WorkflowJob {
  id: string;
  name?: string;
  runsOn?: string;
  timeoutMinutes?: number;
  permissions?: Record<string, string> | string;
  needs: string[];
  steps: WorkflowStep[];
  line: number;
}

export interface ParsedWorkflow {
  filePath: string;
  name: string;
  triggers: string[];
  hasConcurrency: boolean;
  cancelInProgress: boolean;
  hasTopLevelPermissions: boolean;
  topLevelPermissions?: string;
  jobs: WorkflowJob[];
  rawText: string;
}

export interface WorkflowFinding {
  ruleId: string;
  category: RuleCategory;
  severity: Severity;
  file: string;
  jobId?: string;
  line: number;
  title: string;
  detail: string;
  suggestion: string;
  scoreImpact: number;
}

export interface WorkflowFileReport {
  filePath: string;
  workflowName: string;
  triggers: string[];
  jobCount: number;
  stepCount: number;
  score: number;
  grade: 'A' | 'B' | 'C' | 'D' | 'F';
  findings: WorkflowFinding[];
  estimatedTimeSavingsHint: string;
}

export interface DoctorReport {
  tool: string;
  version: string;
  scannedAtUtc: string;
  overallScore: number;
  grade: 'A' | 'B' | 'C' | 'D' | 'F';
  totalWorkflows: number;
  totalFindings: number;
  criticalCount: number;
  highCount: number;
  mediumCount: number;
  lowCount: number;
  workflows: WorkflowFileReport[];
}
