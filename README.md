# Policy Tree

A lightweight visual explorer for AWS IAM relationships across users, roles, groups, and service accounts.

## Features

- 🔍 Parse and display IAM policy JSON with syntax highlighting
- 🌳 Interactive tree view showing users, roles, groups and their attached policies
- 🔎 Filter and search principals by policy name or permission actions

## Installation

```bash
npm install policy-tree
```

## Quick Start

```typescript
import { IAMParser, IAMTree } from 'policy-tree';

// Parse IAM data
const parser = new IAMParser();
parser.addUser({
  name: 'developer',
  arn: 'arn:aws:iam::123456789012:user/developer',
  attachedPolicies: ['arn:aws:iam::aws:policy/ReadOnlyAccess'],
  inlinePolicies: [],
  groups: ['developers']
});

// Build and explore the tree
const tree = parser.buildTree();
console.log(tree.render());
```

## API Reference

### IAMParser

The main class for parsing and organizing IAM entities.

#### Methods

##### `addUser(user: IAMUser): void`
Adds a user to the parser.

```typescript
parser.addUser({
  name: 'admin',
  arn: 'arn:aws:iam::123456789012:user/admin',
  attachedPolicies: ['arn:aws:iam::aws:policy/AdministratorAccess'],
  inlinePolicies: [{
    name: 'custom-policy',
    document: { Version: '2012-10-17', Statement: [] }
  }],
  groups: ['admins']
});
```

##### `addRole(role: IAMRole): void`
Adds a role to the parser.

```typescript
parser.addRole({
  name: 'lambda-execution-role',
  arn: 'arn:aws:iam::123456789012:role/lambda-execution-role',
  attachedPolicies: ['arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole'],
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
});
```

##### `addGroup(group: IAMGroup): void`
Adds a group to the parser.

```typescript
parser.addGroup({
  name: 'developers',
  arn: 'arn:aws:iam::123456789012:group/developers',
  attachedPolicies: ['arn:aws:iam::aws:policy/PowerUserAccess'],
  inlinePolicies: [],
  members: ['developer1', 'developer2']
});
```

##### `addPolicy(policy: IAMPolicy): void`
Adds a managed policy to the parser.

```typescript
parser.addPolicy({
  name: 'CustomPolicy',
  arn: 'arn:aws:iam::123456789012:policy/CustomPolicy',
  document: {
    Version: '2012-10-17',
    Statement: [{
      Effect: 'Allow',
      Action: ['s3:GetObject'],
      Resource: ['arn:aws:s3:::my-bucket/*']
    }]
  },
  attachedTo: ['arn:aws:iam::123456789012:user/developer']
});
```

##### `buildTree(): IAMTree`
Builds an interactive tree from the parsed data.

##### `getEffectivePermissions(principalArn: string): PolicyStatement[]`
Calculates all effective permissions for a principal, including inherited permissions from groups.

### IAMTree

Represents the hierarchical structure of IAM entities.

#### Methods

##### `render(options?: RenderOptions): string`
Renders the tree as a formatted string.

##### `filter(predicate: FilterPredicate): IAMTree`
Filters the tree based on a predicate function.

##### `search(query: string): SearchResult[]`
Searches for entities by name, ARN, or policy actions.

## Types

See [src/types/iam.ts](./src/types/iam.ts) for complete type definitions.

## Examples

See the [examples](./docs/examples/) directory for more usage examples.

## Contributing

Contributions are welcome! Please read our contributing guidelines before submitting a PR.

## License

MIT
