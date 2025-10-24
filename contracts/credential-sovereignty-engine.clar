;; credential-sovereignty-engine - Highlights authorization and access control mechanisms

;; Root authority principal
(define-constant system-custodian tx-sender)

;; Operation status indicators
(define-constant STATUS_ENTRY_MISSING (err u401))
(define-constant STATUS_ENTRY_EXISTS (err u402))
(define-constant STATUS_CONTENT_LENGTH (err u403))
(define-constant STATUS_METRIC_BOUNDS (err u404))
(define-constant STATUS_FORBIDDEN (err u405))
(define-constant STATUS_PRACTITIONER_INVALID (err u406))
(define-constant STATUS_ADMIN_REQUIRED (err u400))
(define-constant STATUS_TAXONOMY_ERROR (err u407))
(define-constant STATUS_PRIVILEGE_DENIED (err u408))

;; Sequential identifier for vault entries
(define-data-var sequential-entry-index uint u0)

;; Principal vault structure for patient information
(define-map patient-information-vault
  { entry-identifier: uint }
  {
    subject-descriptor: (string-ascii 64),
    responsible-practitioner: principal,
    metric-value: uint,
    genesis-height: uint,
    diagnostic-summary: (string-ascii 128),
    taxonomy-labels: (list 10 (string-ascii 32))
  }
)

;; Authorization matrix for vault access
(define-map authorization-matrix
  { entry-identifier: uint, requesting-principal: principal }
  { authorized-flag: bool }
)


;; Primary entry creation function
(define-public (register-patient-information 
  (subject-descriptor (string-ascii 64))
  (metric-value uint)
  (diagnostic-summary (string-ascii 128))
  (taxonomy-labels (list 10 (string-ascii 32)))
)
  (let
    (
      (fresh-entry-identifier (+ (var-get sequential-entry-index) u1))
    )
    ;; Validate subject descriptor boundaries
    (asserts! (> (len subject-descriptor) u0) STATUS_CONTENT_LENGTH)
    (asserts! (< (len subject-descriptor) u65) STATUS_CONTENT_LENGTH)

    ;; Validate metric value boundaries
    (asserts! (> metric-value u0) STATUS_METRIC_BOUNDS)
    (asserts! (< metric-value u1000000000) STATUS_METRIC_BOUNDS)

    ;; Validate diagnostic summary boundaries
    (asserts! (> (len diagnostic-summary) u0) STATUS_CONTENT_LENGTH)
    (asserts! (< (len diagnostic-summary) u129) STATUS_CONTENT_LENGTH)

    ;; Validate taxonomy labels structure
    (asserts! (taxonomy-set-valid? taxonomy-labels) STATUS_TAXONOMY_ERROR)

    ;; Insert entry into vault
    (map-insert patient-information-vault
      { entry-identifier: fresh-entry-identifier }
      {
        subject-descriptor: subject-descriptor,
        responsible-practitioner: tx-sender,
        metric-value: metric-value,
        genesis-height: block-height,
        diagnostic-summary: diagnostic-summary,
        taxonomy-labels: taxonomy-labels
      }
    )

    ;; Grant authorization to creating practitioner
    (map-insert authorization-matrix
      { entry-identifier: fresh-entry-identifier, requesting-principal: tx-sender }
      { authorized-flag: true }
    )

    ;; Increment sequential index
    (var-set sequential-entry-index fresh-entry-identifier)
    (ok fresh-entry-identifier)
  )
)

;; Entry modification function with full validation
(define-public (modify-patient-information 
  (entry-identifier uint)
  (updated-subject-descriptor (string-ascii 64))
  (updated-metric-value uint)
  (updated-diagnostic-summary (string-ascii 128))
  (updated-taxonomy-labels (list 10 (string-ascii 32)))
)
  (let
    (
      (current-vault-entry (unwrap! (map-get? patient-information-vault { entry-identifier: entry-identifier }) STATUS_ENTRY_MISSING))
    )
    ;; Verify entry existence
    (asserts! (vault-entry-exists? entry-identifier) STATUS_ENTRY_MISSING)

    ;; Verify practitioner authority
    (asserts! (is-eq (get responsible-practitioner current-vault-entry) tx-sender) STATUS_FORBIDDEN)

    ;; Validate updated subject descriptor boundaries
    (asserts! (> (len updated-subject-descriptor) u0) STATUS_CONTENT_LENGTH)
    (asserts! (< (len updated-subject-descriptor) u65) STATUS_CONTENT_LENGTH)

    ;; Validate updated metric value boundaries
    (asserts! (> updated-metric-value u0) STATUS_METRIC_BOUNDS)
    (asserts! (< updated-metric-value u1000000000) STATUS_METRIC_BOUNDS)

    ;; Validate updated diagnostic summary boundaries
    (asserts! (> (len updated-diagnostic-summary) u0) STATUS_CONTENT_LENGTH)
    (asserts! (< (len updated-diagnostic-summary) u129) STATUS_CONTENT_LENGTH)

    ;; Validate updated taxonomy labels structure
    (asserts! (taxonomy-set-valid? updated-taxonomy-labels) STATUS_TAXONOMY_ERROR)

    ;; Apply modifications to vault entry
    (map-set patient-information-vault
      { entry-identifier: entry-identifier }
      (merge current-vault-entry { 
        subject-descriptor: updated-subject-descriptor, 
        metric-value: updated-metric-value, 
        diagnostic-summary: updated-diagnostic-summary, 
        taxonomy-labels: updated-taxonomy-labels 
      })
    )
    (ok true)
  )
)


;; Internal validator for taxonomy label format
(define-private (taxonomy-label-valid? (label (string-ascii 32)))
  (and 
    (> (len label) u0)
    (< (len label) u33)
  )
)

;; Internal validator for complete taxonomy set
(define-private (taxonomy-set-valid? (labels (list 10 (string-ascii 32))))
  (and
    (> (len labels) u0)
    (<= (len labels) u10)
    (is-eq (len (filter taxonomy-label-valid? labels)) (len labels))
  )
)

;; Internal checker for vault entry existence
(define-private (vault-entry-exists? (entry-identifier uint))
  (is-some (map-get? patient-information-vault { entry-identifier: entry-identifier }))
)

;; Internal validator for practitioner authority
(define-private (practitioner-has-authority? (entry-identifier uint) (practitioner-principal principal))
  (match (map-get? patient-information-vault { entry-identifier: entry-identifier })
    vault-entry (is-eq (get responsible-practitioner vault-entry) practitioner-principal)
    false
  )
)

;; Internal retrieval of metric value
(define-private (retrieve-metric-internally (entry-identifier uint))
  (default-to u0
    (get metric-value
      (map-get? patient-information-vault { entry-identifier: entry-identifier })
    )
  )
)

;; Fold accumulator for practitioner authority counting
(define-private (accumulate-practitioner-authority (entry-identifier uint) (accumulator uint))
  (match (map-get? patient-information-vault { entry-identifier: entry-identifier })
    vault-entry
      (if (is-eq (get responsible-practitioner vault-entry) tx-sender)
        (+ accumulator u1)
        accumulator
      )
    accumulator
  )
)
;; Authorization grant function
(define-public (authorize-vault-access (entry-identifier uint) (target-principal principal))
  (let
    (
      (vault-entry (unwrap! (map-get? patient-information-vault { entry-identifier: entry-identifier }) STATUS_ENTRY_MISSING))
    )
    ;; Verify practitioner authority
    (asserts! (is-eq (get responsible-practitioner vault-entry) tx-sender) STATUS_FORBIDDEN)

    (ok true)
  )
)

;; Practitioner responsibility transfer function
(define-public (transfer-practitioner-responsibility (entry-identifier uint) (successor-practitioner-principal principal))
  (let
    (
      (existing-vault-entry (unwrap! (map-get? patient-information-vault { entry-identifier: entry-identifier }) STATUS_ENTRY_MISSING))
    )
    ;; Verify entry existence
    (asserts! (vault-entry-exists? entry-identifier) STATUS_ENTRY_MISSING)

    ;; Verify current practitioner authority
    (asserts! (is-eq (get responsible-practitioner existing-vault-entry) tx-sender) STATUS_FORBIDDEN)

    ;; Update practitioner principal
    (map-set patient-information-vault
      { entry-identifier: entry-identifier }
      (merge existing-vault-entry { responsible-practitioner: successor-practitioner-principal })
    )
    (ok true)
  )
)

;; Multi-entry practitioner validation with threshold verification
(define-public (validate-practitioner-credentials 
  (practitioner-principal principal) 
  (entry-identifiers (list 10 uint))
  (threshold-minimum uint)
)
  (let
    (
      (accumulated-authority (fold accumulate-practitioner-authority entry-identifiers u0))
      (entries-evaluated (len entry-identifiers))
    )
    ;; Validate entry identifier list boundaries
    (asserts! (> (len entry-identifiers) u0) STATUS_CONTENT_LENGTH)
    (asserts! (<= (len entry-identifiers) u10) STATUS_CONTENT_LENGTH)

    ;; Validate threshold boundaries
    (asserts! (> threshold-minimum u0) STATUS_METRIC_BOUNDS)
    (asserts! (<= threshold-minimum (len entry-identifiers)) STATUS_METRIC_BOUNDS)

    ;; Verify caller authorization
    (asserts! (or
      (is-eq tx-sender practitioner-principal)
      (is-eq tx-sender system-custodian)
    ) STATUS_FORBIDDEN)

    ;; Verify threshold satisfaction
    (asserts! (>= accumulated-authority threshold-minimum) STATUS_PRACTITIONER_INVALID)

    (ok {
      physician: practitioner-principal,
      authorized-records: accumulated-authority,
      total-records-checked: entries-evaluated,
      authority-percentage: (/ (* accumulated-authority u100) entries-evaluated),
      validation-block: block-height
    })
  )
)

;; Entry integrity verification with comprehensive validation
(define-public (verify-entry-integrity (entry-identifier uint) (expected-metric-value uint) (expected-practitioner-principal principal))
  (let
    (
      (vault-entry (unwrap! (map-get? patient-information-vault { entry-identifier: entry-identifier }) STATUS_ENTRY_MISSING))
      (stored-metric-value (get metric-value vault-entry))
      (stored-practitioner-principal (get responsible-practitioner vault-entry))
      (stored-genesis-height (get genesis-height vault-entry))
    )
    ;; Verify entry existence
    (asserts! (vault-entry-exists? entry-identifier) STATUS_ENTRY_MISSING)

    ;; Validate expected metric value boundaries
    (asserts! (> expected-metric-value u0) STATUS_METRIC_BOUNDS)
    (asserts! (< expected-metric-value u1000000000) STATUS_METRIC_BOUNDS)

    ;; Verify metric value integrity
    (asserts! (is-eq stored-metric-value expected-metric-value) STATUS_METRIC_BOUNDS)

    ;; Verify practitioner integrity
    (asserts! (is-eq stored-practitioner-principal expected-practitioner-principal) STATUS_PRACTITIONER_INVALID)

    ;; Verify genesis height validity
    (asserts! (>= stored-genesis-height u1) STATUS_CONTENT_LENGTH)

    ;; Verify caller access privileges
    (asserts! (or 
      (is-eq tx-sender stored-practitioner-principal)
      (is-some (map-get? authorization-matrix { entry-identifier: entry-identifier, requesting-principal: tx-sender }))
    ) STATUS_FORBIDDEN)

    (ok {
      verified: true,
      magnitude: stored-metric-value,
      physician: stored-practitioner-principal,
      creation-block: stored-genesis-height
    })
  )
)

