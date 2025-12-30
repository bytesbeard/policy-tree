/**
 * Basic Usage Example
 * 
 * This example demonstrates how to use policy-tree to parse
 * and visualize IAM relationships.
 */

import { IAMParser } from '../../src/utils/iam-parser';
import type { IAMUser, IAMRole, IAMGroup, IAMPolicy } from '../../src/types/iam';

// Create a parser instance
const parser = new IAMParser();

// Define some sample IAM entities
const adminUser: IAMUser = {
  name: 'admin',
  arn: 'arn:aws:iam::123456789012:user/admin',
  attachedPolicies: ['arn:aws:iam::aws:policy/AdministratorAccess'],
  inlinePolicies: [],
  groups: ['admins']
};

const developerUser: IAMUser = {
  name: 'developer',
  arn: 'arn:aws:iam::123456789012:user/developer',
  attachedPolicies: [],
  inlinePolicies: [{
    name: 'developer-s3-access',
    document: {
      Version: '2012-10-17',
      Statement: [{
        Effect: 'Allow',
        Action: ['s3:GetObject', 's3:PutObject'],
        Resource: ['arn:aws:s3:::dev-bucket/*']
      }]
    }
  }],
  groups: ['developers']
};

const lambdaRole: IAMRole = {
  name: 'lambda-execution-role',
  arn: 'arn:aws:iam::123456789012:role/lambda-execution-role',
  attachedPolicies: [
    'arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole'
  ],
  inlinePolicies: [],
  trustPolicy: {
    Version: '2012-10-17',
    Statement: [{
      Effect: 'Allow',
      Principal: { Service: 'lambda.amazonaws.com' },
      Action: 'sts:AssumeRole'
    }]
  },
  assumableBy: ['lambda.amazonaws.com']
};

const developersGroup: IAMGroup = {
  name: 'developers',
  arn: 'arn:aws:iam::123456789012:group/developers',
  attachedPolicies: ['arn:aws:iam::aws:policy/PowerUserAccess'],
  inlinePolicies: [],
  members: ['developer']
};

const adminsGroup: IAMGroup = {
  name: 'admins',
  arn: 'arn:aws:iam::123456789012:group/admins',
  attachedPolicies: ['arn:aws:iam::aws:policy/AdministratorAccess'],
  inlinePolicies: [],
  members: ['admin']
};

// Add entities to parser
parser.addUser(adminUser);
parser.addUser(developerUser);
parser.addRole(lambdaRole);
parser.addGroup(developersGroup);
parser.addGroup(adminsGroup);

// Build the tree
const tree = parser.buildTree();

// Display the tree structure
console.log('=== IAM Policy Tree ===\n');
console.log(tree.render());

// Get effective permissions for a user
console.log('\n=== Effective Permissions for developer ===\n');
const developerPermissions = parser.getEffectivePermissions(
  'arn:aws:iam::123456789012:user/developer'
);
console.log(JSON.stringify(developerPermissions, null, 2));

// Search for entities with S3 permissions
console.log('\n=== Search Results for "s3" ===\n');
const searchResults = tree.search('s3');
searchResults.forEach(result => {
  console.log(`- ${result.type}: ${result.name} (${result.arn})`);
});
