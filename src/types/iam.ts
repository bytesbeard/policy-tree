/**
 * AWS IAM type definitions for the policy tree explorer
 */

export interface IAMPolicyStatement {
  Sid?: string;
  Effect: 'Allow' | 'Deny';
  Action: string | string[];
  Resource: string | string[];
  Condition?: Record<string, Record<string, string | string[]>>;
  Principal?: string | Record<string, string | string[]>;
}

export interface IAMPolicyDocument {
  Version: string;
  Statement: IAMPolicyStatement[];
}

export interface IAMPolicy {
  PolicyName: string;
  PolicyId: string;
  Arn: string;
  Document: IAMPolicyDocument;
  Description?: string;
  CreateDate?: string;
  UpdateDate?: string;
}

export interface IAMUser {
  UserName: string;
  UserId: string;
  Arn: string;
  Path: string;
  CreateDate: string;
  AttachedPolicies: IAMPolicy[];
  InlinePolicies: IAMPolicy[];
  Groups: string[];
}

export interface IAMRole {
  RoleName: string;
  RoleId: string;
  Arn: string;
  Path: string;
  AssumeRolePolicyDocument: IAMPolicyDocument;
  AttachedPolicies: IAMPolicy[];
  InlinePolicies: IAMPolicy[];
  Description?: string;
  MaxSessionDuration?: number;
}

export interface IAMGroup {
  GroupName: string;
  GroupId: string;
  Arn: string;
  Path: string;
  CreateDate: string;
  AttachedPolicies: IAMPolicy[];
  InlinePolicies: IAMPolicy[];
  Members: string[];
}

export interface IAMServiceAccount {
  ServiceAccountName: string;
  Namespace: string;
  Arn: string;
  AttachedPolicies: IAMPolicy[];
  TrustPolicy?: IAMPolicyDocument;
}

export type IAMPrincipal = IAMUser | IAMRole | IAMGroup | IAMServiceAccount;

export type PrincipalType = 'user' | 'role' | 'group' | 'serviceAccount';

export interface TreeNode {
  id: string;
  label: string;
  type: PrincipalType | 'policy' | 'statement';
  children?: TreeNode[];
  data?: IAMPrincipal | IAMPolicy | IAMPolicyStatement;
  expanded?: boolean;
}
