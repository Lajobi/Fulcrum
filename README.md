# Fulcrum - Advanced Authentication Balance & Leverage System

Fulcrum is a comprehensive smart contract built for the Stacks blockchain that provides advanced authentication, authorization, and access control capabilities. As a subsidiary contract to BitPass, Fulcrum delivers enterprise-grade security features including multi-factor authentication, role-based access control, and sophisticated session management.

## Overview

Fulcrum transforms traditional authentication systems by leveraging blockchain technology to create immutable, transparent, and highly secure access control mechanisms. The system is designed to handle complex organizational security requirements while maintaining flexibility and scalability.

## Key Features

### Role-Based Access Control (RBAC)
- **Hierarchical Role System**: Supports multiple permission levels from Guest (1) to Admin (100)
- **Dynamic Role Assignment**: Grant and revoke roles with optional expiration dates
- **Role Inheritance**: Higher-level roles can manage lower-level permissions
- **Flexible Permissions**: Each role can define which other roles it can grant

### Multi-Factor Authentication (MFA)
- **Multiple Factor Types**: Support for passwords, SMS, email, TOTP, and biometric authentication
- **Backup Codes**: Emergency access through secure backup codes
- **Challenge-Response System**: Step-by-step authentication verification
- **Factor Verification**: Cryptographic verification of authentication factors

### Access Policy Management
- **Resource-Based Policies**: Define access rules for specific resources or resource patterns
- **Time-Based Restrictions**: Control access based on time windows
- **IP Whitelisting**: Restrict access to specific network locations
- **Factor Requirements**: Set minimum authentication factor requirements per policy

### Session Management
- **Concurrent Session Limits**: Control maximum simultaneous sessions per user
- **Timeout Policies**: Configure idle and absolute session timeouts
- **Fresh Authentication**: Require recent authentication for sensitive operations
- **Device Binding**: Optionally bind sessions to specific devices

### Security Features
- **Failed Attempt Tracking**: Monitor and respond to authentication failures
- **Account Lockouts**: Automatic lockout mechanisms for suspicious activity
- **Security Levels**: Configurable system-wide security posture
- **Contract Pause**: Emergency pause functionality for security incidents

## Core Components

### Role Management
The role system provides a foundation for access control with hierarchical permissions:

```clarity
;; Create a new role
(create-role role-id role-name permission-level can-grant-roles)

;; Grant role to user
(grant-role user-id role-id expires-at)

;; Revoke user role
(revoke-role user-id role-id)
```

### Authentication Factors
Multi-factor authentication is handled through a flexible factor system:

```clarity
;; Add authentication factor
(add-auth-factor user-id factor-id factor-type factor-data backup-codes)

;; Verify authentication factor
(verify-auth-factor user-id factor-id verification-data)

;; Create MFA challenge
(create-mfa-challenge user-id required-factors challenge-data)
```

### Access Policies
Define and enforce access rules for resources:

```clarity
;; Create access policy
(create-policy policy-id policy-name resource-pattern required-roles required-factors session-timeout)

;; Check access permission
(check-access user-id resource policy-id)
```

### Session Policies
Manage session behavior and security:

```clarity
;; Set session policy
(set-session-policy user-id max-concurrent idle-timeout absolute-timeout require-fresh-auth)
```

## Data Structures

### User Roles
- Role assignments with permission levels
- Expiration dates and grant tracking
- Activation status and metadata

### Authentication Factors
- Multiple factor types per user
- Verification status and usage tracking
- Backup codes and security metadata

### Access Policies
- Resource pattern matching
- Role and factor requirements
- Time-based and location restrictions

### Session Policies
- Timeout configurations
- Concurrent session limits
- Device and location binding

### Security Tracking
- Failed authentication attempts
- Account lockout status
- MFA challenge progress

## Security Model

### Permission Levels
- **Admin (100)**: Full system access and user management
- **Moderator (50)**: Limited administrative functions
- **User (10)**: Standard user permissions
- **Guest (1)**: Basic access only

### Authentication Flow
1. User initiates authentication request
2. System determines required factors based on policies
3. MFA challenge created with required factors
4. User completes each required authentication factor
5. Access granted upon successful completion of all factors

### Access Control Flow
1. User requests access to resource
2. System identifies applicable access policies
3. Verifies user has required roles
4. Confirms sufficient authentication factors
5. Checks time, location, and session constraints
6. Grants or denies access based on policy evaluation

## Administrative Functions

### Contract Management
- Pause/unpause contract operations
- Update security levels
- Monitor contract statistics

### Security Operations
- Track failed authentication attempts
- Manage account lockouts
- Monitor system security metrics

## Integration with BitPass

Fulcrum operates as a subsidiary contract to BitPass, providing enhanced authentication and authorization capabilities. The integration allows:

- Seamless user authentication across both systems
- Unified role and permission management
- Coordinated security policy enforcement
- Shared audit trails and logging

## Contract Constants

### Limits and Thresholds
- Maximum roles per user: 10
- Maximum factors per user: 5
- Default session timeout: 72 blocks (~12 hours)
- Maximum failed attempts: 5
- Minimum password strength: 3

### Role Hierarchy
- Admin: 100 points
- Moderator: 50 points  
- User: 10 points
- Guest: 1 point

## Usage Examples

### Setting Up a Basic User
```clarity
;; Grant user role
(grant-role user-id "USER_ROLE" (some (+ stacks-block-height u52560))) ;; Expires in ~1 year

;; Add password factor
(add-auth-factor user-id "PWD_001" "password" encrypted-password backup-codes)

;; Add TOTP factor
(add-auth-factor user-id "TOTP_001" "totp" totp-secret backup-codes)
```

### Creating an Access Policy
```clarity
;; Create policy for sensitive resources
(create-policy "SENSITIVE_001" "Sensitive Resource Access" "/admin/*" 
               (list admin-role-id) u2 u3600) ;; Requires admin role and 2 factors, 1 hour timeout
```

### Performing Authentication
```clarity
;; Create MFA challenge
(create-mfa-challenge user-id (list "password" "totp") challenge-data)

;; Complete password step
(complete-mfa-step challenge-id "password" password-proof)

;; Complete TOTP step
(complete-mfa-step challenge-id "totp" totp-proof)

;; Check access
(check-access user-id "/admin/settings" "SENSITIVE_001")
```
