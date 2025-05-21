import {
  IAMPolicyDocument,
  IAMPolicyStatement,
  IAMPolicy,
  IAMUser,
  IAMRole,
  IAMGroup,
  IAMPrincipal,
  PrincipalType,
  TreeNode
} from '../types/iam';

/**
 * Parses a JSON string into an IAM Policy Document
 */
export function parsePolicyDocument(json: string): IAMPolicyDocument {
  try {
    const parsed = JSON.parse(json);
    
    if (!parsed.Version || !parsed.Statement) {
      throw new Error('Invalid policy document: missing Version or Statement');
    }
    
    if (!Array.isArray(parsed.Statement)) {
      parsed.Statement = [parsed.Statement];
    }
    
    return parsed as IAMPolicyDocument;
  } catch (error) {
    if (error instanceof SyntaxError) {
      throw new Error(`Invalid JSON: ${error.message}`);
    }
    throw error;
  }
}

/**
 * Extracts all actions from a policy document
 */
export function extractActions(policy: IAMPolicyDocument): string[] {
  const actions = new Set<string>();
  
  for (const statement of policy.Statement) {
    const statementActions = Array.isArray(statement.Action)
      ? statement.Action
      : [statement.Action];
    
    statementActions.forEach(action => actions.add(action));
  }
  
  return Array.from(actions).sort();
}

/**
 * Extracts all resources from a policy document
 */
export function extractResources(policy: IAMPolicyDocument): string[] {
  const resources = new Set<string>();
  
  for (const statement of policy.Statement) {
    const statementResources = Array.isArray(statement.Resource)
      ? statement.Resource
      : [statement.Resource];
    
    statementResources.forEach(resource => resources.add(resource));
  }
  
  return Array.from(resources).sort();
}

/**
 * Determines the type of an IAM principal
 */
export function getPrincipalType(principal: IAMPrincipal): PrincipalType {
  if ('UserName' in principal) return 'user';
  if ('RoleName' in principal) return 'role';
  if ('GroupName' in principal) return 'group';
  if ('ServiceAccountName' in principal) return 'serviceAccount';
  throw new Error('Unknown principal type');
}

/**
 * Gets the display name for a principal
 */
export function getPrincipalName(principal: IAMPrincipal): string {
  if ('UserName' in principal) return principal.UserName;
  if ('RoleName' in principal) return principal.RoleName;
  if ('GroupName' in principal) return principal.GroupName;
  if ('ServiceAccountName' in principal) return principal.ServiceAccountName;
  return 'Unknown';
}

/**
 * Gets all attached policies for a principal
 */
export function getAllPolicies(principal: IAMPrincipal): IAMPolicy[] {
  const policies: IAMPolicy[] = [];
  
  if ('AttachedPolicies' in principal) {
    policies.push(...principal.AttachedPolicies);
  }
  
  if ('InlinePolicies' in principal) {
    policies.push(...(principal as IAMUser | IAMRole | IAMGroup).InlinePolicies);
  }
  
  return policies;
}

/**
 * Converts an IAM principal to a tree node structure
 */
export function principalToTreeNode(principal: IAMPrincipal): TreeNode {
  const type = getPrincipalType(principal);
  const name = getPrincipalName(principal);
  const policies = getAllPolicies(principal);
  
  return {
    id: principal.Arn,
    label: name,
    type,
    data: principal,
    expanded: false,
    children: policies.map(policy => policyToTreeNode(policy))
  };
}

/**
 * Converts an IAM policy to a tree node structure
 */
export function policyToTreeNode(policy: IAMPolicy): TreeNode {
  return {
    id: policy.Arn || policy.PolicyName,
    label: policy.PolicyName,
    type: 'policy',
    data: policy,
    expanded: false,
    children: policy.Document.Statement.map((statement, index) =>
      statementToTreeNode(statement, index)
    )
  };
}

/**
 * Converts a policy statement to a tree node structure
 */
export function statementToTreeNode(
  statement: IAMPolicyStatement,
  index: number
): TreeNode {
  const actions = Array.isArray(statement.Action)
    ? statement.Action
    : [statement.Action];
  
  const label = statement.Sid || `Statement ${index + 1}: ${statement.Effect}`;
  
  return {
    id: `${statement.Sid || index}-${actions[0]}`,
    label,
    type: 'statement',
    data: statement,
    expanded: false
  };
}
