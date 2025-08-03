import { IAMParser } from '../iam-parser';

describe('IAMParser', () => {
  let parser: IAMParser;

  beforeEach(() => {
    parser = new IAMParser();
  });

  describe('parsePolicy', () => {
    it('should handle valid policy JSON', () => {
      const policyJson = JSON.stringify({
        Version: '2012-10-17',
        Statement: [{
          Effect: 'Allow',
          Action: 's3:GetObject',
          Resource: '*'
        }]
      });

      const policy = parser.parsePolicy(policyJson, 'TestPolicy');
      
      expect(policy).not.toBeNull();
      expect(policy?.name).toBe('TestPolicy');
      expect(policy?.statements).toHaveLength(1);
    });

    it('should handle empty Statement array', () => {
      const policyJson = JSON.stringify({
        Version: '2012-10-17',
        Statement: []
      });

      const policy = parser.parsePolicy(policyJson, 'EmptyPolicy');
      
      expect(policy).not.toBeNull();
      expect(policy?.statements).toHaveLength(0);
    });

    it('should handle missing Statement property', () => {
      const policyJson = JSON.stringify({
        Version: '2012-10-17'
      });

      const policy = parser.parsePolicy(policyJson, 'NoStatementPolicy');
      
      expect(policy).not.toBeNull();
      expect(policy?.statements).toHaveLength(0);
    });

    it('should return null for invalid JSON', () => {
      const policy = parser.parsePolicy('not valid json', 'BadPolicy');
      
      expect(policy).toBeNull();
    });
  });

  describe('parsePrincipal', () => {
    it('should create valid principal', () => {
      const principal = parser.parsePrincipal('test-user', 'user');
      
      expect(principal).not.toBeNull();
      expect(principal?.name).toBe('test-user');
      expect(principal?.type).toBe('user');
    });

    it('should return null for empty name', () => {
      const principal = parser.parsePrincipal('', 'user');
      
      expect(principal).toBeNull();
    });

    it('should return null for whitespace-only name', () => {
      const principal = parser.parsePrincipal('   ', 'user');
      
      expect(principal).toBeNull();
    });

    it('should trim whitespace from name', () => {
      const principal = parser.parsePrincipal('  test-user  ', 'user');
      
      expect(principal?.name).toBe('test-user');
    });
  });

  describe('attachPolicy', () => {
    it('should attach policy to principal', () => {
      const policyJson = JSON.stringify({
        Version: '2012-10-17',
        Statement: [{ Effect: 'Allow', Action: '*', Resource: '*' }]
      });
      
      const policy = parser.parsePolicy(policyJson, 'TestPolicy');
      const principal = parser.parsePrincipal('test-user', 'user');
      
      const result = parser.attachPolicy(principal!.id, policy!.id);
      
      expect(result).toBe(true);
      expect(principal?.attachedPolicies).toHaveLength(1);
    });

    it('should prevent duplicate attachments', () => {
      const policyJson = JSON.stringify({
        Version: '2012-10-17',
        Statement: [{ Effect: 'Allow', Action: '*', Resource: '*' }]
      });
      
      const policy = parser.parsePolicy(policyJson, 'TestPolicy');
      const principal = parser.parsePrincipal('test-user', 'user');
      
      parser.attachPolicy(principal!.id, policy!.id);
      const secondResult = parser.attachPolicy(principal!.id, policy!.id);
      
      expect(secondResult).toBe(false);
      expect(principal?.attachedPolicies).toHaveLength(1);
    });

    it('should return false for non-existent principal', () => {
      const policyJson = JSON.stringify({
        Version: '2012-10-17',
        Statement: [{ Effect: 'Allow', Action: '*', Resource: '*' }]
      });
      
      const policy = parser.parsePolicy(policyJson, 'TestPolicy');
      const result = parser.attachPolicy('fake-id', policy!.id);
      
      expect(result).toBe(false);
    });

    it('should return false for non-existent policy', () => {
      const principal = parser.parsePrincipal('test-user', 'user');
      const result = parser.attachPolicy(principal!.id, 'fake-policy-id');
      
      expect(result).toBe(false);
    });
  });
});