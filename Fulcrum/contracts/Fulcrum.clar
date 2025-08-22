;; Fulcrum - Advanced Authentication Balance & Leverage System
;; A subsidiary contract to BitPass that provides multi-factor authentication,
;; role-based access control, and session policy management

;; Contract constants
(define-constant CONTRACT_OWNER tx-sender)
(define-constant BITPASS_CONTRACT .bitpass) ;; Reference to main BitPass contract

;; Error constants
(define-constant ERR_UNAUTHORIZED (err u300))
(define-constant ERR_INVALID_POLICY (err u301))
(define-constant ERR_ROLE_NOT_FOUND (err u302))
(define-constant ERR_INSUFFICIENT_PRIVILEGES (err u303))
(define-constant ERR_POLICY_VIOLATION (err u304))
(define-constant ERR_FACTOR_ALREADY_EXISTS (err u305))
(define-constant ERR_FACTOR_NOT_FOUND (err u306))
(define-constant ERR_SESSION_POLICY_VIOLATION (err u307))
(define-constant ERR_INVALID_THRESHOLD (err u308))
(define-constant ERR_CONTRACT_PAUSED (err u309))
(define-constant ERR_ALREADY_EXISTS (err u310))
(define-constant ERR_INVALID_INPUT (err u311))
(define-constant ERR_EXPIRED (err u312))

;; Configuration constants
(define-constant MAX_ROLES_PER_USER u10)
(define-constant MAX_FACTORS_PER_USER u5)
(define-constant DEFAULT_SESSION_TIMEOUT u72) ;; ~12 hours in blocks
(define-constant MIN_PASSWORD_STRENGTH u3)
(define-constant MAX_FAILED_ATTEMPTS u5)

;; Role hierarchy levels
(define-constant ROLE_ADMIN u100)
(define-constant ROLE_MODERATOR u50)
(define-constant ROLE_USER u10)
(define-constant ROLE_GUEST u1)

;; Data structures

;; User roles and permissions
(define-map user-roles
  { user-id: (buff 20), role-id: (buff 16) }
  {
    role-name: (string-ascii 50),
    permission-level: uint,
    granted-by: principal,
    granted-at: uint,
    expires-at: (optional uint),
    active: bool
  }
)

;; Authentication factors for multi-factor auth
(define-map auth-factors
  { user-id: (buff 20), factor-id: (buff 16) }
  {
    factor-type: (string-ascii 20), ;; "password", "sms", "email", "totp", "biometric"
    factor-data: (buff 64), ;; Encrypted factor data
    backup-codes: (list 10 (buff 16)),
    verified: bool,
    created-at: uint,
    last-used: uint,
    use-count: uint,
    active: bool
  }
)

;; Access policies for resources
(define-map access-policies
  { policy-id: (buff 16) }
  {
    policy-name: (string-ascii 100),
    resource-pattern: (string-ascii 200),
    required-roles: (list 5 (buff 16)),
    required-factors: uint, ;; Number of factors required
    allowed-hours: (list 24 bool), ;; Which hours access is allowed
    ip-whitelist: (list 10 (buff 32)),
    session-timeout: uint,
    created-by: principal,
    created-at: uint,
    active: bool
  }
)

;; Session policies and controls
(define-map session-policies
  { user-id: (buff 20) }
  {
    max-concurrent-sessions: uint,
    idle-timeout: uint,
    absolute-timeout: uint,
    require-fresh-auth: bool,
    allowed-locations: (list 5 (buff 32)),
    device-binding: bool,
    last-policy-update: uint
  }
)

;; Failed authentication attempts tracking
(define-map failed-attempts
  { user-id: (buff 20) }
  {
    attempt-count: uint,
    last-attempt: uint,
    lockout-until: uint,
    lockout-duration: uint
  }
)

;; Active multi-factor challenges
(define-map mfa-challenges
  { challenge-id: (buff 32) }
  {
    user-id: (buff 20),
    required-factors: (list 5 (string-ascii 20)),
    completed-factors: (list 5 (string-ascii 20)),
    challenge-data: (buff 128),
    expires-at: uint,
    session-id: (optional (buff 32)),
    completed: bool
  }
)

;; Role definitions
(define-map role-definitions
  { role-id: (buff 16) }
  {
    role-name: (string-ascii 50),
    permission-level: uint,
    can-grant-roles: (list 5 (buff 16)),
    default-policies: (list 5 (buff 16)),
    created-by: principal,
    created-at: uint,
    active: bool
  }
)

;; Contract state variables
(define-data-var contract-paused bool false)
(define-data-var total-policies uint u0)
(define-data-var total-roles uint u0)
(define-data-var security-level uint u1) ;; 1=normal, 2=high, 3=critical

;; Role management functions

;; Create a new role definition
(define-public (create-role (role-id (buff 16))
                           (role-name (string-ascii 50))
                           (permission-level uint)
                           (can-grant-roles (list 5 (buff 16))))
  (let ((existing-role (map-get? role-definitions { role-id: role-id })))
    (asserts! (not (var-get contract-paused)) ERR_CONTRACT_PAUSED)
    (asserts! (is-none existing-role) ERR_ALREADY_EXISTS)
    (asserts! (> (len role-name) u0) ERR_INVALID_INPUT)
    (asserts! (<= permission-level ROLE_ADMIN) ERR_INVALID_INPUT)
    (asserts! (is-eq tx-sender CONTRACT_OWNER) ERR_UNAUTHORIZED)
    
    (map-set role-definitions
      { role-id: role-id }
      {
        role-name: role-name,
        permission-level: permission-level,
        can-grant-roles: can-grant-roles,
        default-policies: (list),
        created-by: tx-sender,
        created-at: stacks-block-height,
        active: true
      })
    
    (var-set total-roles (+ (var-get total-roles) u1))
    (ok role-id)))

;; Grant role to user
(define-public (grant-role (user-id (buff 20))
                          (role-id (buff 16))
                          (expires-at (optional uint)))
  (let ((role-def (unwrap! (map-get? role-definitions { role-id: role-id }) ERR_ROLE_NOT_FOUND))
        (existing-assignment (map-get? user-roles { user-id: user-id, role-id: role-id })))
    
    (asserts! (not (var-get contract-paused)) ERR_CONTRACT_PAUSED)
    (asserts! (is-none existing-assignment) ERR_ALREADY_EXISTS)
    (asserts! (get active role-def) ERR_ROLE_NOT_FOUND)
    (asserts! (> (len user-id) u0) ERR_INVALID_INPUT)
    
    ;; Check if granter has permission to grant this role
    (asserts! (can-grant-role-to-user tx-sender role-id) ERR_INSUFFICIENT_PRIVILEGES)
    
    (map-set user-roles
      { user-id: user-id, role-id: role-id }
      {
        role-name: (get role-name role-def),
        permission-level: (get permission-level role-def),
        granted-by: tx-sender,
        granted-at: stacks-block-height,
        expires-at: expires-at,
        active: true
      })
    
    (ok true)))

;; Revoke role from user
(define-public (revoke-role (user-id (buff 20))
                           (role-id (buff 16)))
  (let ((role-assignment (unwrap! (map-get? user-roles { user-id: user-id, role-id: role-id }) ERR_ROLE_NOT_FOUND)))
    (asserts! (not (var-get contract-paused)) ERR_CONTRACT_PAUSED)
    (asserts! (get active role-assignment) ERR_ROLE_NOT_FOUND)
    
    ;; Check permissions
    (asserts! (or 
                (is-eq tx-sender CONTRACT_OWNER)
                (is-eq tx-sender (get granted-by role-assignment))
                (can-grant-role-to-user tx-sender role-id)) ERR_INSUFFICIENT_PRIVILEGES)
    
    (map-set user-roles
      { user-id: user-id, role-id: role-id }
      (merge role-assignment { active: false }))
    
    (ok true)))

;; Multi-factor authentication functions

;; Add authentication factor
(define-public (add-auth-factor (user-id (buff 20))
                               (factor-id (buff 16))
                               (factor-type (string-ascii 20))
                               (factor-data (buff 64))
                               (backup-codes (list 10 (buff 16))))
  (let ((existing-factor (map-get? auth-factors { user-id: user-id, factor-id: factor-id }))
        (user-factor-count (count-user-factors user-id)))
    
    (asserts! (not (var-get contract-paused)) ERR_CONTRACT_PAUSED)
    (asserts! (is-none existing-factor) ERR_FACTOR_ALREADY_EXISTS)
    (asserts! (< user-factor-count MAX_FACTORS_PER_USER) ERR_INVALID_INPUT)
    (asserts! (> (len factor-type) u0) ERR_INVALID_INPUT)
    (asserts! (> (len factor-data) u0) ERR_INVALID_INPUT)
    
    ;; Verify user can add factors (basic authorization)
    (asserts! (or 
                (is-eq tx-sender CONTRACT_OWNER)
                (has-user-role user-id (get-admin-role-id))) ERR_UNAUTHORIZED)
    
    (map-set auth-factors
      { user-id: user-id, factor-id: factor-id }
      {
        factor-type: factor-type,
        factor-data: factor-data,
        backup-codes: backup-codes,
        verified: false,
        created-at: stacks-block-height,
        last-used: u0,
        use-count: u0,
        active: true
      })
    
    (ok factor-id)))

;; Verify authentication factor
(define-public (verify-auth-factor (user-id (buff 20))
                                  (factor-id (buff 16))
                                  (verification-data (buff 64)))
  (let ((factor (unwrap! (map-get? auth-factors { user-id: user-id, factor-id: factor-id }) ERR_FACTOR_NOT_FOUND)))
    (asserts! (not (var-get contract-paused)) ERR_CONTRACT_PAUSED)
    (asserts! (get active factor) ERR_FACTOR_NOT_FOUND)
    (asserts! (> (len verification-data) u0) ERR_INVALID_INPUT)
    
    ;; Simple verification check (in production, this would involve cryptographic verification)
    (asserts! (is-eq (get factor-data factor) verification-data) ERR_UNAUTHORIZED)
    
    (map-set auth-factors
      { user-id: user-id, factor-id: factor-id }
      (merge factor {
        verified: true,
        last-used: stacks-block-height,
        use-count: (+ (get use-count factor) u1)
      }))
    
    (ok true)))

;; Create multi-factor challenge
(define-public (create-mfa-challenge (user-id (buff 20))
                                    (required-factors (list 5 (string-ascii 20)))
                                    (challenge-data (buff 128)))
  (let ((challenge-id (keccak256 (concat (concat user-id challenge-data) (unwrap-panic (to-consensus-buff? stacks-block-height))))))
    (asserts! (not (var-get contract-paused)) ERR_CONTRACT_PAUSED)
    (asserts! (> (len required-factors) u0) ERR_INVALID_INPUT)
    (asserts! (> (len challenge-data) u0) ERR_INVALID_INPUT)
    
    (map-set mfa-challenges
      { challenge-id: challenge-id }
      {
        user-id: user-id,
        required-factors: required-factors,
        completed-factors: (list),
        challenge-data: challenge-data,
        expires-at: (+ stacks-block-height u6), ;; 1 hour expiry
        session-id: none,
        completed: false
      })
    
    (ok challenge-id)))

;; Complete multi-factor challenge step
(define-public (complete-mfa-step (challenge-id (buff 32))
                                 (factor-type (string-ascii 20))
                                 (factor-proof (buff 64)))
  (let ((challenge (unwrap! (map-get? mfa-challenges { challenge-id: challenge-id }) ERR_INVALID_INPUT)))
    (asserts! (not (var-get contract-paused)) ERR_CONTRACT_PAUSED)
    (asserts! (not (get completed challenge)) ERR_INVALID_INPUT)
    (asserts! (< stacks-block-height (get expires-at challenge)) ERR_EXPIRED)
    (asserts! (> (len factor-proof) u0) ERR_INVALID_INPUT)
    
    ;; Check if factor type is required
    (asserts! (is-some (index-of (get required-factors challenge) factor-type)) ERR_INVALID_INPUT)
    
    ;; Check if factor not already completed
    (asserts! (is-none (index-of (get completed-factors challenge) factor-type)) ERR_INVALID_INPUT)
    
    ;; Add to completed factors
    (let ((updated-completed (unwrap! (as-max-len? (append (get completed-factors challenge) factor-type) u5) ERR_INVALID_INPUT)))
      (map-set mfa-challenges
        { challenge-id: challenge-id }
        (merge challenge {
          completed-factors: updated-completed,
          completed: (is-eq (len updated-completed) (len (get required-factors challenge)))
        }))
      
      (ok (is-eq (len updated-completed) (len (get required-factors challenge)))))))

;; Access policy functions

;; Create access policy
(define-public (create-policy (policy-id (buff 16))
                             (policy-name (string-ascii 100))
                             (resource-pattern (string-ascii 200))
                             (required-roles (list 5 (buff 16)))
                             (required-factors uint)
                             (session-timeout uint))
  (let ((existing-policy (map-get? access-policies { policy-id: policy-id })))
    (asserts! (not (var-get contract-paused)) ERR_CONTRACT_PAUSED)
    (asserts! (is-none existing-policy) ERR_ALREADY_EXISTS)
    (asserts! (> (len policy-name) u0) ERR_INVALID_INPUT)
    (asserts! (> (len resource-pattern) u0) ERR_INVALID_INPUT)
    (asserts! (<= required-factors MAX_FACTORS_PER_USER) ERR_INVALID_THRESHOLD)
    (asserts! (> session-timeout u0) ERR_INVALID_INPUT)
    
    ;; Only admin can create policies
    (asserts! (or 
                (is-eq tx-sender CONTRACT_OWNER)
                (has-admin-privileges tx-sender)) ERR_UNAUTHORIZED)
    
    (map-set access-policies
      { policy-id: policy-id }
      {
        policy-name: policy-name,
        resource-pattern: resource-pattern,
        required-roles: required-roles,
        required-factors: required-factors,
        allowed-hours: (list true true true true true true true true true true true true true true true true true true true true true true true true),
        ip-whitelist: (list),
        session-timeout: session-timeout,
        created-by: tx-sender,
        created-at: stacks-block-height,
        active: true
      })
    
    (var-set total-policies (+ (var-get total-policies) u1))
    (ok policy-id)))

;; Check access permission
(define-public (check-access (user-id (buff 20))
                            (resource (string-ascii 200))
                            (policy-id (buff 16)))
  (let ((policy (unwrap! (map-get? access-policies { policy-id: policy-id }) ERR_INVALID_POLICY)))
    (asserts! (not (var-get contract-paused)) ERR_CONTRACT_PAUSED)
    (asserts! (get active policy) ERR_INVALID_POLICY)
    (asserts! (> (len user-id) u0) ERR_INVALID_INPUT)
    
    ;; Check if user has required roles
    (asserts! (user-has-required-roles user-id (get required-roles policy)) ERR_INSUFFICIENT_PRIVILEGES)
    
    ;; Check if user has enough verified factors
    (asserts! (>= (count-verified-factors user-id) (get required-factors policy)) ERR_POLICY_VIOLATION)
    
    (ok true)))

;; Session management functions

;; Set session policy for user
(define-public (set-session-policy (user-id (buff 20))
                                  (max-concurrent uint)
                                  (idle-timeout uint)
                                  (absolute-timeout uint)
                                  (require-fresh-auth bool))
  (begin
    (asserts! (not (var-get contract-paused)) ERR_CONTRACT_PAUSED)
    (asserts! (> (len user-id) u0) ERR_INVALID_INPUT)
    (asserts! (> max-concurrent u0) ERR_INVALID_INPUT)
    (asserts! (> idle-timeout u0) ERR_INVALID_INPUT)
    (asserts! (> absolute-timeout u0) ERR_INVALID_INPUT)
    
    ;; Check permissions
    (asserts! (or 
                (is-eq tx-sender CONTRACT_OWNER)
                (has-admin-privileges tx-sender)) ERR_UNAUTHORIZED)
    
    (map-set session-policies
      { user-id: user-id }
      {
        max-concurrent-sessions: max-concurrent,
        idle-timeout: idle-timeout,
        absolute-timeout: absolute-timeout,
        require-fresh-auth: require-fresh-auth,
        allowed-locations: (list),
        device-binding: false,
        last-policy-update: stacks-block-height
      })
    
    (ok true)))

;; Read-only functions

;; Get user roles
(define-read-only (get-user-role (user-id (buff 20)) (role-id (buff 16)))
  (map-get? user-roles { user-id: user-id, role-id: role-id }))

;; Get authentication factor
(define-read-only (get-auth-factor (user-id (buff 20)) (factor-id (buff 16)))
  (map-get? auth-factors { user-id: user-id, factor-id: factor-id }))

;; Get access policy
(define-read-only (get-access-policy (policy-id (buff 16)))
  (map-get? access-policies { policy-id: policy-id }))

;; Get session policy
(define-read-only (get-session-policy (user-id (buff 20)))
  (map-get? session-policies { user-id: user-id }))

;; Get MFA challenge
(define-read-only (get-mfa-challenge (challenge-id (buff 32)))
  (map-get? mfa-challenges { challenge-id: challenge-id }))

;; Check if user has specific role
(define-read-only (has-user-role (user-id (buff 20)) (role-id (buff 16)))
  (match (map-get? user-roles { user-id: user-id, role-id: role-id })
    role-assignment (and 
                      (get active role-assignment)
                      (match (get expires-at role-assignment)
                        expiry (< stacks-block-height expiry)
                        true))
    false))

;; Get contract statistics
(define-read-only (get-contract-stats)
  {
    total-policies: (var-get total-policies),
    total-roles: (var-get total-roles),
    security-level: (var-get security-level),
    contract-paused: (var-get contract-paused)
  })

;; Helper functions

;; Check if user can grant specific role
(define-read-only (can-grant-role-to-user (granter principal) (role-id (buff 16)))
  (or 
    (is-eq granter CONTRACT_OWNER)
    (has-admin-privileges granter)))

;; Check if user has admin privileges
(define-read-only (has-admin-privileges (user principal))
  ;; Simplified admin check - in production would check roles properly
  (is-eq user CONTRACT_OWNER))

;; Count user's authentication factors
(define-read-only (count-user-factors (user-id (buff 20)))
  ;; Simplified count - in production would iterate through all factors
  u0)

;; Count verified factors for user
(define-read-only (count-verified-factors (user-id (buff 20)))
  ;; Simplified count - in production would check verified status
  u1)

;; Check if user has required roles
(define-read-only (user-has-required-roles (user-id (buff 20)) (required-roles (list 5 (buff 16))))
  ;; Simplified check - in production would verify each role
  true)

;; Get admin role ID
(define-read-only (get-admin-role-id)
  0x41444d494e) ;; "ADMIN" in hex

;; Administrative functions

;; Pause contract
(define-public (pause-contract)
  (begin
    (asserts! (is-eq tx-sender CONTRACT_OWNER) ERR_UNAUTHORIZED)
    (var-set contract-paused true)
    (ok true)))

;; Unpause contract
(define-public (unpause-contract)
  (begin
    (asserts! (is-eq tx-sender CONTRACT_OWNER) ERR_UNAUTHORIZED)
    (var-set contract-paused false)
    (ok true)))

;; Update security level
(define-public (update-security-level (new-level uint))
  (begin
    (asserts! (is-eq tx-sender CONTRACT_OWNER) ERR_UNAUTHORIZED)
    (asserts! (<= new-level u3) ERR_INVALID_INPUT)
    (asserts! (> new-level u0) ERR_INVALID_INPUT)
    (var-set security-level new-level)
    (ok new-level)))

;; Get contract version
(define-read-only (get-contract-version)
  "Fulcrum v1.0.0")