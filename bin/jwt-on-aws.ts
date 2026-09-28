#!/usr/bin/env node
import * as cdk from 'aws-cdk-lib/core';
import { JwtOnAwsStack } from '../lib/jwt-on-aws-stack';

const app = new cdk.App();

new JwtOnAwsStack(app, 'JwtOnAws', {
  description:
    'JWT on AWS: Cognito issues the tokens, API Gateway verifies them (native JWT authorizer + Lambda authorizer), Lambda reads the claims',
  // The stack is environment-agnostic on purpose: it only uses ${AWS::Region},
  // so the same template deploys to whatever account/region your CLI points at.
});
