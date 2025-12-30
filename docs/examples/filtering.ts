/**
 * Filtering Example
 * 
 * This example demonstrates how to filter and search
 * the IAM tree for specific entities and permissions.
 */

import { IAMParser } from '../../src/utils/iam-parser';
import type { IAMTreeNode, FilterPredicate } from '../../src/types/iam';

const parser = new IAMParser();

// Add sample data
parser.addUser({
  name: 'ec2-admin',
  arn: 'arn:aws:iam::123456789012:user/ec2-admin',
  attachedPolicies: ['arn:aws:iam::aws:policy/AmazonEC2FullAccess'],
  inlinePolicies: [],
  groups: []
});

parser.addUser({
  name: 's3-admin',
  arn: 'arn:aws:iam::123456789012:user/s3-admin',
  attachedPolicies: ['arn:aws:iam::aws:policy/AmazonS3FullAccess'],
  inlinePolicies: [],
  groups: []
});

parser.addRole({
  name: 'ec2-instance-role',
  arn: 'arn:aws:iam::123456789012:role/ec2-instance-role',
  attachedPolicies: ['arn:aws:iam::aws:policy/AmazonEC2ReadOnlyAccess'],
  inlinePolicies: [{
    name: 'ssm-access',
    document: {
      Version: '2012-10-17',
      Statement: [{
        Effect: 'Allow',
        Action: ['ssm:GetParameter', 'ssm:GetParameters'],
        Resource: ['*']
      }]
    }
  }],
  trustPolicy: {
    Version: '2012-10-17',
    Statement: [{
      Effect: 'Allow',
      Principal: { Service: 'ec2.amazonaws.com' },
      Action: 'sts:AssumeRole'
    }]
  },
  assumableBy: ['ec2.amazonaws.com']
});

const tree = parser.buildTree();

// Filter by entity type
console.log('=== Users Only ===\n');
const usersOnly: FilterPredicate = (node: IAMTreeNode) => node.type === 'user';
const filteredTree = tree.filter(usersOnly);
console.log(filteredTree.render());

// Filter by policy name pattern
console.log('\n=== Entities with EC2 Policies ===\n');
const ec2Filter: FilterPredicate = (node: IAMTreeNode) => {
  return node.attachedPolicies?.some(p => p.toLowerCase().includes('ec2')) ?? false;
};
const ec2Tree = tree.filter(ec2Filter);
console.log(ec2Tree.render());

// Search by action
console.log('\n=== Search for SSM Actions ===\n');
const ssmResults = tree.search('ssm:');
ssmResults.forEach(result => {
  console.log(`Found in ${result.type} "${result.name}":`);
  console.log(`  Policy: ${result.matchedPolicy}`);
  console.log(`  Action: ${result.matchedAction}`);
});

// Complex filter: principals that can be assumed by AWS services
console.log('\n=== Service-Assumable Roles ===\n');
const serviceRoles: FilterPredicate = (node: IAMTreeNode) => {
  if (node.type !== 'role') return false;
  return (node.assumableBy ?? []).some(principal => 
    principal.endsWith('.amazonaws.com')
  );
};
const serviceRolesTree = tree.filter(serviceRoles);
console.log(serviceRolesTree.render());
