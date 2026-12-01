export interface BasicRecommendation {
  title: string;
  affectedCheck: string;
  reason: string;
  observedEvidence: string | null;
  severity: 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL';
  suggestedAction: string;
  expectedBenefit: string;
  limitationsOrPrerequisites: string;
  assessmentRequired: boolean;
}

export interface BasicRecommendationCheckInput {
  checkType: string;
  status: string;
  summary: string | null;
  observedValue: string | null;
  recommendationCode: string | null;
  evidence: Record<string, unknown> | null;
}

export interface BasicRecommendationFindingInput {
  checkType: string | null;
  severity: string;
  title: string;
  detail: string | null;
}
