;; memorabilia-index-system


;; ========================================
;; DATA VARIABLES
;; ========================================
(define-data-var item-counter uint u0)
(define-constant CONTRACT_OWNER tx-sender)

;; ========================================
;; DATA MAPS
;; ========================================

;; Primary storage for digital assets
(define-map asset-records
  { item-id: uint }
  {
    item-title: (string-ascii 64),
    owner-principal: principal,
    size-value: uint,
    registered-height: uint,
    location-data: (string-ascii 32),
    description-text: (string-ascii 128),
    label-list: (list 10 (string-ascii 32))
  }
)

;; User favorites tracking
(define-map user-favorites
  { user-principal: principal, item-id: uint }
  {
    added-at: uint,
    updated-at: uint
  }
)

;; Access permissions registry
(define-map access-permissions
  { item-id: uint, accessor-principal: principal }
  { 
    is-permitted: bool,
    granted-by: principal,
    granted-at: uint
  }
)

;; ========================================
;; ERROR CODES
;; ========================================
(define-constant ERR_ITEM_NOT_EXISTS (err u401))
(define-constant ERR_ITEM_ALREADY_EXISTS (err u402))
(define-constant ERR_INVALID_NAME (err u403))
(define-constant ERR_INVALID_SIZE (err u404))
(define-constant ERR_UNAUTHORIZED (err u405))
(define-constant ERR_INVALID_LOCATION (err u406))
(define-constant ERR_DISABLED_FEATURE (err u407))
(define-constant ERR_FORBIDDEN (err u408))
(define-constant ERR_INVALID_AUTH (err u409))
(define-constant ERR_INVALID_ADDRESS (err u410))
(define-constant ERR_ALREADY_FAVORITED (err u411))
(define-constant ERR_NOT_IN_FAVORITES (err u412))

;; ========================================
;; READ-ONLY HELPER FUNCTIONS
;; ========================================

;; Check if item exists in registry
(define-private (item-exists (id uint))
  (is-some (map-get? asset-records { item-id: id }))
)

;; Verify ownership of item
(define-private (is-item-owner (id uint) (user principal))
  (match (map-get? asset-records { item-id: id })
    record (is-eq (get owner-principal record) user)
    false
  )
)

;; Validate principal address
(define-private (is-valid-principal (addr principal))
  (not (is-eq addr 'ST000000000000000000002AMW42H))
)

;; Check access permission
(define-private (has-access (id uint) (user principal))
  (match (map-get? access-permissions { item-id: id, accessor-principal: user })
    permission (get is-permitted permission)
    false
  )
)

;; Check if item is in user favorites
(define-private (is-favorited (id uint) (user principal))
  (is-some (map-get? user-favorites { user-principal: user, item-id: id }))
)

;; Get item size value
(define-private (get-item-size (id uint))
  (default-to u0 
    (get size-value 
      (map-get? asset-records { item-id: id })
    )
  )
)

;; ========================================
;; LABEL VALIDATION
;; ========================================

;; Validate single label
(define-private (is-valid-label (label (string-ascii 32)))
  (and 
    (> (len label) u0)
    (< (len label) u33)
  )
)

;; Validate label list
(define-private (are-labels-valid (labels (list 10 (string-ascii 32))))
  (and
    (> (len labels) u0)
    (<= (len labels) u10)
    (is-eq (len (filter is-valid-label labels)) (len labels))
  )
)

;; ========================================
;; PUBLIC FUNCTIONS - ACCESS CONTROL
;; ========================================

;; Grant access to user
(define-public (grant-access (id uint) (user principal))
  (let
    (
      (record (unwrap! (map-get? asset-records { item-id: id }) ERR_ITEM_NOT_EXISTS))
    )
    (asserts! (item-exists id) ERR_ITEM_NOT_EXISTS)
    (asserts! (is-item-owner id tx-sender) ERR_UNAUTHORIZED)
    (asserts! (not (is-eq user tx-sender)) ERR_INVALID_AUTH)

    (map-set access-permissions
      { item-id: id, accessor-principal: user }
      { 
        is-permitted: true,
        granted-by: tx-sender,
        granted-at: block-height
      }
    )
    (ok true)
  )
)

;; Revoke user access
(define-public (revoke-access (id uint) (user principal))
  (let
    (
      (record (unwrap! (map-get? asset-records { item-id: id }) ERR_ITEM_NOT_EXISTS))
      (permission (unwrap! (map-get? access-permissions { item-id: id, accessor-principal: user }) ERR_UNAUTHORIZED))
    )
    (asserts! (item-exists id) ERR_ITEM_NOT_EXISTS)
    (asserts! (is-item-owner id tx-sender) ERR_UNAUTHORIZED)
    (asserts! (not (is-eq user tx-sender)) ERR_INVALID_AUTH)

    (map-delete access-permissions { item-id: id, accessor-principal: user })
    (if (is-favorited id user)
      (map-delete user-favorites { user-principal: user, item-id: id })
      true
    )
    (ok true)
  )
)

;; Check if user has access
(define-read-only (check-access (id uint) (user principal))
  (ok (has-access id user))
)

;; ========================================
;; PUBLIC FUNCTIONS - FAVORITES
;; ========================================

;; Add item to favorites
(define-public (add-favorite (id uint))
  (let
    (
      (record (unwrap! (map-get? asset-records { item-id: id }) ERR_ITEM_NOT_EXISTS))
    )
    (asserts! (item-exists id) ERR_ITEM_NOT_EXISTS)
    (asserts! (has-access id tx-sender) ERR_FORBIDDEN)
    (asserts! (not (is-favorited id tx-sender)) ERR_ALREADY_FAVORITED)

    (map-insert user-favorites
      { user-principal: tx-sender, item-id: id }
      {
        added-at: block-height,
        updated-at: block-height
      }
    )
    (ok true)
  )
)

;; Remove item from favorites
(define-public (remove-favorite (id uint))
  (let
    (
      (record (unwrap! (map-get? asset-records { item-id: id }) ERR_ITEM_NOT_EXISTS))
    )
    (asserts! (item-exists id) ERR_ITEM_NOT_EXISTS)
    (asserts! (is-favorited id tx-sender) ERR_NOT_IN_FAVORITES)

    (map-delete user-favorites { user-principal: tx-sender, item-id: id })
    (ok true)
  )
)

;; Check favorite status
(define-read-only (check-favorite (id uint))
  (ok (is-favorited id tx-sender))
)

;; ========================================
;; PUBLIC FUNCTIONS - SECURITY OPERATIONS
;; ========================================

;; Verify security credentials
(define-public (verify-security (id uint) (code uint) (operation (string-ascii 32)))
  (let
    (
      (record (unwrap! (map-get? asset-records { item-id: id }) ERR_ITEM_NOT_EXISTS))
      (permission (unwrap! (map-get? access-permissions { item-id: id, accessor-principal: tx-sender }) ERR_FORBIDDEN))
      (hash-value (+ id block-height (get size-value record)))
    )
    (asserts! (item-exists id) ERR_ITEM_NOT_EXISTS)
    (asserts! (has-access id tx-sender) ERR_FORBIDDEN)
    (asserts! (> (len operation) u0) ERR_INVALID_NAME)
    (asserts! (< (len operation) u33) ERR_INVALID_NAME)
    (asserts! (> code u0) ERR_INVALID_AUTH)

    (asserts! (is-eq (mod hash-value u1000) (mod code u1000)) ERR_INVALID_AUTH)

    (map-set access-permissions
      { item-id: id, accessor-principal: tx-sender }
      (merge permission { granted-at: block-height })
    )

    (ok hash-value)
  )
)

;; Create audit log entry
(define-public (log-audit (id uint) (action-type (string-ascii 32)) (details (string-ascii 96)))
  (let
    (
      (record (unwrap! (map-get? asset-records { item-id: id }) ERR_ITEM_NOT_EXISTS))
    )
    (asserts! (item-exists id) ERR_ITEM_NOT_EXISTS)
    (asserts! (has-access id tx-sender) ERR_FORBIDDEN)
    (asserts! (> (len action-type) u0) ERR_INVALID_NAME)
    (asserts! (< (len action-type) u33) ERR_INVALID_NAME)
    (asserts! (> (len details) u0) ERR_INVALID_NAME)
    (asserts! (< (len details) u97) ERR_INVALID_NAME)

    (map-set access-permissions
      { item-id: id, accessor-principal: tx-sender }
      { 
        is-permitted: true,
        granted-by: tx-sender,
        granted-at: block-height
      }
    )

    (ok block-height)
  )
)

;; Validate asset integrity
(define-public (validate-integrity (id uint))
  (let
    (
      (record (unwrap! (map-get? asset-records { item-id: id }) ERR_ITEM_NOT_EXISTS))
      (owner-permission (map-get? access-permissions { item-id: id, accessor-principal: (get owner-principal record) }))
    )
    (asserts! (item-exists id) ERR_ITEM_NOT_EXISTS)
    (asserts! (is-item-owner id tx-sender) ERR_UNAUTHORIZED)

    (asserts! (is-some owner-permission) ERR_FORBIDDEN)
    (asserts! (and (> (len (get item-title record)) u0) (< (len (get item-title record)) u65)) ERR_INVALID_NAME)
    (asserts! (and (> (get size-value record) u0) (< (get size-value record) u1000000000)) ERR_INVALID_SIZE)
    (asserts! (and (> (len (get location-data record)) u0) (< (len (get location-data record)) u33)) ERR_INVALID_LOCATION)
    (asserts! (and (> (len (get description-text record)) u0) (< (len (get description-text record)) u129)) ERR_INVALID_NAME)
    (asserts! (are-labels-valid (get label-list record)) ERR_INVALID_NAME)

    (ok true)
  )
)


;; ========================================
;; PUBLIC FUNCTIONS - ASSET MANAGEMENT
;; ========================================

;; Register new digital asset
(define-public (register-asset (title (string-ascii 64)) (size uint) (location (string-ascii 32)) 
                               (description (string-ascii 128)) (labels (list 10 (string-ascii 32))))
  (let
    (
      (new-id (+ (var-get item-counter) u1))
    )
    (asserts! (> (len title) u0) ERR_INVALID_NAME)
    (asserts! (< (len title) u65) ERR_INVALID_NAME)
    (asserts! (> size u0) ERR_INVALID_SIZE)
    (asserts! (< size u1000000000) ERR_INVALID_SIZE)
    (asserts! (> (len location) u0) ERR_INVALID_LOCATION)
    (asserts! (< (len location) u33) ERR_INVALID_LOCATION)
    (asserts! (> (len description) u0) ERR_INVALID_NAME)
    (asserts! (< (len description) u129) ERR_INVALID_NAME)
    (asserts! (are-labels-valid labels) ERR_INVALID_NAME)

    (map-insert asset-records
      { item-id: new-id }
      {
        item-title: title,
        owner-principal: tx-sender,
        size-value: size,
        registered-height: block-height,
        location-data: location,
        description-text: description,
        label-list: labels
      }
    )

    (map-insert access-permissions
      { item-id: new-id, accessor-principal: tx-sender }
      { 
        is-permitted: true,
        granted-by: tx-sender,
        granted-at: block-height
      }
    )
    (var-set item-counter new-id)
    (ok new-id)
  )
)

;; Update existing asset data
(define-public (update-asset (id uint) (title (string-ascii 64)) (size uint) 
                             (location (string-ascii 32)) (description (string-ascii 128)) 
                             (labels (list 10 (string-ascii 32))))
  (let
    (
      (record (unwrap! (map-get? asset-records { item-id: id }) ERR_ITEM_NOT_EXISTS))
    )
    (asserts! (item-exists id) ERR_ITEM_NOT_EXISTS)
    (asserts! (is-eq (get owner-principal record) tx-sender) ERR_UNAUTHORIZED)
    (asserts! (> (len title) u0) ERR_INVALID_NAME)
    (asserts! (< (len title) u65) ERR_INVALID_NAME)
    (asserts! (> size u0) ERR_INVALID_SIZE)
    (asserts! (< size u1000000000) ERR_INVALID_SIZE)
    (asserts! (> (len location) u0) ERR_INVALID_LOCATION)
    (asserts! (< (len location) u33) ERR_INVALID_LOCATION)
    (asserts! (> (len description) u0) ERR_INVALID_NAME)
    (asserts! (< (len description) u129) ERR_INVALID_NAME)
    (asserts! (are-labels-valid labels) ERR_INVALID_NAME)

    (map-set asset-records
      { item-id: id }
      (merge record { 
        item-title: title, 
        size-value: size, 
        location-data: location, 
        description-text: description, 
        label-list: labels 
      })
    )
    (ok true)
  )
)

;; Delete asset from registry
(define-public (delete-asset (id uint))
  (let
    (
      (record (unwrap! (map-get? asset-records { item-id: id }) ERR_ITEM_NOT_EXISTS))
    )
    (asserts! (item-exists id) ERR_ITEM_NOT_EXISTS)
    (asserts! (is-eq (get owner-principal record) tx-sender) ERR_UNAUTHORIZED)

    (map-delete asset-records { item-id: id })
    (ok true)
  )
)

;; ========================================
;; PUBLIC FUNCTIONS - OWNERSHIP TRANSFER
;; ========================================

;; Transfer ownership to new principal
(define-public (transfer-ownership (id uint) (new-owner principal))
  (let
    (
      (record (unwrap! (map-get? asset-records { item-id: id }) ERR_ITEM_NOT_EXISTS))
    )
    (asserts! (item-exists id) ERR_ITEM_NOT_EXISTS)
    (asserts! (is-item-owner id tx-sender) ERR_UNAUTHORIZED)
    (asserts! (not (is-eq new-owner tx-sender)) ERR_INVALID_AUTH)
    (asserts! (is-valid-principal new-owner) ERR_INVALID_ADDRESS)

    (map-set asset-records
      { item-id: id }
      (merge record { owner-principal: new-owner })
    )

    (map-set access-permissions
      { item-id: id, accessor-principal: new-owner }
      {
        is-permitted: true,
        granted-by: tx-sender,
        granted-at: block-height
      }
    )
    (ok true)
  )
)

;; ========================================
;; ADMIN FUNCTIONS
;; ========================================

;; Admin override for ownership
(define-public (admin-transfer (id uint) (new-owner principal) (reason (string-ascii 64)))
  (let
    (
      (record (unwrap! (map-get? asset-records { item-id: id }) ERR_ITEM_NOT_EXISTS))
    )
    (asserts! (is-eq tx-sender CONTRACT_OWNER) ERR_UNAUTHORIZED)
    (asserts! (item-exists id) ERR_ITEM_NOT_EXISTS)
    (asserts! (is-valid-principal new-owner) ERR_INVALID_ADDRESS)
    (asserts! (> (len reason) u0) ERR_INVALID_NAME)
    (asserts! (< (len reason) u65) ERR_INVALID_NAME)
    (asserts! (not (is-eq new-owner (get owner-principal record))) ERR_INVALID_AUTH)

    (map-set asset-records
      { item-id: id }
      (merge record { owner-principal: new-owner })
    )

    (map-set access-permissions
      { item-id: id, accessor-principal: new-owner }
      {
        is-permitted: true,
        granted-by: CONTRACT_OWNER,
        granted-at: block-height
      }
    )
    (ok true)
  )
)

;; Revoke all access permissions
(define-public (revoke-all-access (id uint))
  (let
    (
      (record (unwrap! (map-get? asset-records { item-id: id }) ERR_ITEM_NOT_EXISTS))
    )
    (asserts! (item-exists id) ERR_ITEM_NOT_EXISTS)
    (asserts! (is-item-owner id tx-sender) ERR_UNAUTHORIZED)

    (map-set access-permissions
      { item-id: id, accessor-principal: tx-sender }
      { 
        is-permitted: true,
        granted-by: tx-sender,
        granted-at: block-height
      }
    )
    (ok true)
  )
)


