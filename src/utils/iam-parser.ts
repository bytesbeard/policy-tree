import {
  IAMPolicy,
  IAMPrincipal,
  IAMStatement,
  PolicyDocument,
  PrincipalType,
  ParsedIAMData,
  PolicyAttachment
} from '../types/iam';

export class IAMParser {
  private policies: Map<string, IAMPolicy> = new Map();
  private principals: Map<string, IAMPrincipal> = new Map();

  parsePolicy(policyJson: string, policyName: string): IAMPolicy | null {
    try {
      const document: PolicyDocument = JSON.parse(policyJson);
      
      if (!document || !document.Statement) {
        console.warn(`Policy ${policyName} has no statements`);
        return {
          id: this.generateId('policy'),
          name: policyName,
          document: { Version: document?.Version || '2012-10-17', Statement: [] },
          statements: []
        };
      }

      const statements: IAMStatement[] = (document.Statement || []).map((stmt, index) => ({
        sid: stmt.Sid || `Statement${index}`,
        effect: stmt.Effect || 'Deny',
        actions: this.normalizeToArray(stmt.Action),
        resources: this.normalizeToArray(stmt.Resource),
        conditions: stmt.Condition
      }));

      const policy: IAMPolicy = {
        id: this.generateId('policy'),
        name: policyName,
        document,
        statements
      };

      this.policies.set(policy.id, policy);
      return policy;
    } catch (error) {
      console.error(`Failed to parse policy ${policyName}:`, error);
      return null;
    }
  }

  parsePrincipal(
    name: string,
    type: PrincipalType,
    arn?: string,
    metadata?: Record<string, unknown>
  ): IAMPrincipal | null {
    if (!name || name.trim() === '') {
      console.warn('Cannot create principal with empty name');
      return null;
    }

    const principal: IAMPrincipal = {
      id: this.generateId(type),
      name: name.trim(),
      type,
      arn: arn || this.generateArn(type, name),
      attachedPolicies: [],
      metadata
    };

    this.principals.set(principal.id, principal);
    return principal;
  }

  attachPolicy(principalId: string, policyId: string, attachmentType: 'direct' | 'inherited' | 'inline' = 'direct'): boolean {
    const principal = this.principals.get(principalId);
    const policy = this.policies.get(policyId);

    if (!principal) {
      console.warn(`Principal ${principalId} not found`);
      return false;
    }
    
    if (!policy) {
      console.warn(`Policy ${policyId} not found`);
      return false;
    }

    // Check for duplicate attachment
    const existingAttachment = principal.attachedPolicies.find(
      a => a.policyId === policyId && a.attachmentType === attachmentType
    );
    
    if (existingAttachment) {
      console.warn(`Policy ${policyId} already attached to ${principalId}`);
      return false;
    }

    const attachment: PolicyAttachment = {
      policyId,
      policyName: policy.name,
      attachmentType
    };

    principal.attachedPolicies.push(attachment);
    return true;
  }

  getParsedData(): ParsedIAMData {
    return {
      policies: Array.from(this.policies.values()),
      principals: Array.from(this.principals.values())
    };
  }

  findPrincipalsByPolicy(policyId: string): IAMPrincipal[] {
    return Array.from(this.principals.values()).filter(
      principal => principal.attachedPolicies.some(p => p.policyId === policyId)
    );
  }

  findPrincipalsByAction(action: string): IAMPrincipal[] {
    const matchingPolicyIds = new Set<string>();
    
    this.policies.forEach((policy, id) => {
      const hasAction = policy.statements.some(stmt =>
        stmt.actions.some(a => this.matchesAction(a, action))
      );
      if (hasAction) {
        matchingPolicyIds.add(id);
      }
    });

    return Array.from(this.principals.values()).filter(
      principal => principal.attachedPolicies.some(p => matchingPolicyIds.has(p.policyId))
    );
  }

  clear(): void {
    this.policies.clear();
    this.principals.clear();
  }

  private normalizeToArray(value: string | string[] | undefined): string[] {
    if (!value) return [];
    if (Array.isArray(value)) return value;
    return [value];
  }

  private generateId(prefix: string): string {
    return `${prefix}_${Date.now()}_${Math.random().toString(36).substr(2, 9)}`;
  }

  private generateArn(type: PrincipalType, name: string): string {
    const typeMap: Record<PrincipalType, string> = {
      user: 'user',
      role: 'role',
      group: 'group',
      'service-account': 'user'
    };
    return `arn:aws:iam::*:${typeMap[type]}/${name}`;
  }

  private matchesAction(pattern: string, action: string): boolean {
    if (pattern === '*') return true;
    
    const regexPattern = pattern
      .replace(/\*/g, '.*')
      .replace(/\?/g, '.');
    
    return new RegExp(`^${regexPattern}$`, 'i').test(action);
  }
}

export const iamParser = new IAMParser();