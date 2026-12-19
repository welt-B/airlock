package rag

import (
	"context"
	"database/sql"
	"encoding/binary"
	"fmt"
	"math"
	"sort"
	"strings"
	"time"
	"unicode"

	"github.com/airlock-dev/airlock/internal/github"
	"github.com/airlock-dev/airlock/internal/llm"
	"github.com/airlock-dev/airlock/internal/store"
)

const (
	defaultTopK       = 5
	minCandidateLimit = 20
	maxFTS5Tokens     = 24
	embedBatchSize    = 64
	snippetMaxRunes   = 400

	// Reciprocal Rank Fusion parameters.
	// RRF beats raw BM25 + cosine linear normalization because SQLite FTS5
	// bm25() returns unbounded negative scores whose scale varies with query
	// length and corpus IDF, whereas dense embedding cosine scores cluster in a
	// narrow positive band. Fusing pure rank positions (1/(k+rank)) keeps both
	// signals balanced without fragile per-corpus calibration.
	rrfK             = 60.0
	rrfLexicalWeight = 0.55
	rrfVectorWeight  = 0.45
)

var fts5Operators = map[string]bool{
	"AND":  true,
	"OR":   true,
	"NOT":  true,
	"NEAR": true,
}

// SearchResult represents a single deduplicated citation returned by Engine.Search.
type SearchResult struct {
	CitationID string
	SourceType string
	Title      string
	Snippet    string
	Score      float64
}

// Engine indexes repository documentation and closed issues into SQLite FTS5
// with optional dense float32 embeddings, falling back cleanly to BM25-only
// ranking when embedder is nil.
type Engine struct {
	store    *store.Store
	embedder llm.Embedder
}

// NewEngine constructs a Hybrid RAG engine backed by st. Passing a nil embedder
// enables pure SQLite FTS5 BM25 indexing and search with zero external API calls.
func NewEngine(st *store.Store, embedder llm.Embedder) *Engine {
	return &Engine{
		store:    st,
		embedder: embedder,
	}
}

// SanitizeFTS5Query converts arbitrary user text (including Go stack traces,
// slice expressions, colons, hyphens, wildcards, and FTS5 boolean operators)
// into a safe SQLite FTS5 OR query.
//
// Raw issue bodies and stack traces routinely contain syntax characters such as
// `:`, `[`, `]`, `*`, `/`, `"`, or reserved keywords (`AND`, `OR`, `NOT`,
// `NEAR`) that cause SQLite FTS5 MATCH to fail with syntax errors. Extracting
// Unicode letter/digit/underscore tokens, dropping boolean keywords, quoting
// each token with internal quotes doubled, and capping token count prevents
// both query crashes and overly deep FTS5 expression trees.
func SanitizeFTS5Query(raw string) string {
	var (
		seen   = make(map[string]bool)
		quoted []string
		cur    []rune
	)
	flush := func() {
		if len(cur) == 0 {
			return
		}
		tok := string(cur)
		cur = cur[:0]
		if fts5Operators[tok] {
			return
		}
		key := strings.ToLower(tok)
		if seen[key] || len(quoted) >= maxFTS5Tokens {
			return
		}
		seen[key] = true
		quoted = append(quoted, quoteFTS5Token(tok))
	}

	for _, r := range raw {
		if unicode.IsLetter(r) || unicode.IsDigit(r) || r == '_' {
			cur = append(cur, r)
			continue
		}
		flush()
		if len(quoted) >= maxFTS5Tokens {
			break
		}
	}
	flush()
	return strings.Join(quoted, " OR ")
}

func quoteFTS5Token(tok string) string {
	return `"` + strings.ReplaceAll(tok, `"`, `""`) + `"`
}

type existingChunkMeta struct {
	hash    string
	blobLen int
}

type rankedChunk struct {
	chunkID    string
	citationID string
	sourceType string
	title      string
	content    string
	score      float64
}

// IndexRepo incrementally indexes Markdown docs under repoPath (if non-empty)
// and closedIssues for repo. Unchanged chunks (matching SHA-256 content hash,
// and already carrying an embedding when an embedder is configured) are skipped
// without re-embedding or rewriting SQLite. Stale chunks removed from disk or
// closedIssues are pruned from both rag_chunks and rag_chunks_fts atomically.
func (e *Engine) IndexRepo(ctx context.Context, repo, repoPath string, closedIssues []github.Issue) (int, error) {
	if e == nil || e.store == nil || e.store.DB() == nil {
		return 0, fmt.Errorf("rag: engine store is nil")
	}
	repo = strings.TrimSpace(repo)
	if repo == "" {
		return 0, fmt.Errorf("rag: repo must not be empty")
	}
	if err := ctx.Err(); err != nil {
		return 0, err
	}

	var desired []ragChunk
	if strings.TrimSpace(repoPath) != "" {
		docChunks, err := chunkMarkdownDocs(repo, repoPath)
		if err != nil {
			return 0, err
		}
		desired = append(desired, docChunks...)
	}
	desired = append(desired, chunkIssues(repo, closedIssues)...)

	db := e.store.DB()
	existing, err := loadExistingChunkMeta(ctx, db, repo)
	if err != nil {
		return 0, err
	}

	desiredIDs := make(map[string]bool, len(desired))
	var toUpsert []ragChunk
	for _, ch := range desired {
		desiredIDs[ch.chunkID] = true
		prev, ok := existing[ch.chunkID]
		needsEmbed := e.embedder != nil && prev.blobLen == 0
		if ok && prev.hash == ch.hash && !needsEmbed {
			continue
		}
		toUpsert = append(toUpsert, ch)
	}

	var toDelete []string
	for id := range existing {
		if !desiredIDs[id] {
			toDelete = append(toDelete, id)
		}
	}
	sort.Strings(toDelete)

	if len(toUpsert) == 0 && len(toDelete) == 0 {
		return 0, nil
	}

	if e.embedder != nil && len(toUpsert) > 0 {
		if err := e.populateEmbeddings(ctx, toUpsert); err != nil {
			return 0, err
		}
	}

	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return 0, fmt.Errorf("rag: begin index tx: %w", err)
	}
	defer func() {
		_ = tx.Rollback()
	}()

	for _, id := range toDelete {
		if _, err := tx.ExecContext(ctx, `DELETE FROM rag_chunks WHERE chunk_id = ?`, id); err != nil {
			return 0, fmt.Errorf("rag: delete stale chunk %q: %w", id, err)
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM rag_chunks_fts WHERE chunk_id = ?`, id); err != nil {
			return 0, fmt.Errorf("rag: delete stale fts chunk %q: %w", id, err)
		}
	}

	now := time.Now().UTC()
	for _, ch := range toUpsert {
		var blobArg any
		if len(ch.embedding) > 0 {
			blobArg = ch.embedding
		}
		if _, err := tx.ExecContext(ctx, `
			INSERT INTO rag_chunks (
				chunk_id, repo, citation_id, source_type, title, content, content_hash, embedding_blob, updated_at
			) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
			ON CONFLICT(chunk_id) DO UPDATE SET
				repo = excluded.repo,
				citation_id = excluded.citation_id,
				source_type = excluded.source_type,
				title = excluded.title,
				content = excluded.content,
				content_hash = excluded.content_hash,
				embedding_blob = excluded.embedding_blob,
				updated_at = excluded.updated_at
		`, ch.chunkID, ch.repo, ch.citationID, ch.sourceType, ch.title, ch.content, ch.hash, blobArg, now); err != nil {
			return 0, fmt.Errorf("rag: upsert chunk %q: %w", ch.chunkID, err)
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM rag_chunks_fts WHERE chunk_id = ?`, ch.chunkID); err != nil {
			return 0, fmt.Errorf("rag: clear fts chunk %q: %w", ch.chunkID, err)
		}
		if _, err := tx.ExecContext(ctx, `
			INSERT INTO rag_chunks_fts (chunk_id, repo, citation_id, title, content)
			VALUES (?, ?, ?, ?, ?)
		`, ch.chunkID, ch.repo, ch.citationID, ch.title, ch.content); err != nil {
			return 0, fmt.Errorf("rag: insert fts chunk %q: %w", ch.chunkID, err)
		}
	}

	if err := tx.Commit(); err != nil {
		return 0, fmt.Errorf("rag: commit index tx: %w", err)
	}
	return len(toUpsert), nil
}

// Search retrieves up to topK deduplicated citations for repo using hybrid FTS5
// BM25 + cosine similarity fused via Reciprocal Rank Fusion (k=60, 0.55 lexical
// + 0.45 semantic). When embedder is nil, Search runs strictly on FTS5 BM25.
func (e *Engine) Search(ctx context.Context, repo, query string, topK int) ([]SearchResult, error) {
	if e == nil || e.store == nil || e.store.DB() == nil {
		return nil, fmt.Errorf("rag: engine store is nil")
	}
	repo = strings.TrimSpace(repo)
	if repo == "" {
		return nil, fmt.Errorf("rag: repo must not be empty")
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if topK <= 0 {
		topK = defaultTopK
	}
	candidateLimit := topK * 4
	if candidateLimit < minCandidateLimit {
		candidateLimit = minCandidateLimit
	}

	lexicalHits, err := e.searchLexical(ctx, repo, query, candidateLimit)
	if err != nil {
		return nil, err
	}

	if e.embedder == nil {
		return fuseAndDedupe(lexicalHits, nil, false, topK), nil
	}

	vectorHits, err := e.searchVector(ctx, repo, query, candidateLimit)
	if err != nil {
		return nil, err
	}
	return fuseAndDedupe(lexicalHits, vectorHits, true, topK), nil
}

func (e *Engine) populateEmbeddings(ctx context.Context, chunks []ragChunk) error {
	for start := 0; start < len(chunks); start += embedBatchSize {
		if err := ctx.Err(); err != nil {
			return err
		}
		end := start + embedBatchSize
		if end > len(chunks) {
			end = len(chunks)
		}
		batch := chunks[start:end]
		texts := make([]string, len(batch))
		for i, ch := range batch {
			if ch.title != "" {
				texts[i] = ch.title + "\n\n" + ch.content
			} else {
				texts[i] = ch.content
			}
		}
		vecs, err := e.embedder.Embed(ctx, texts)
		if err != nil {
			return fmt.Errorf("rag: embed batch [%d:%d]: %w", start, end, err)
		}
		if len(vecs) != len(batch) {
			return fmt.Errorf("rag: embed batch [%d:%d] returned %d vectors, want %d", start, end, len(vecs), len(batch))
		}
		for i, vec := range vecs {
			chunks[start+i].embedding = encodeFloat32s(vec)
		}
	}
	return nil
}

func loadExistingChunkMeta(ctx context.Context, db *sql.DB, repo string) (map[string]existingChunkMeta, error) {
	rows, err := db.QueryContext(ctx, `
		SELECT chunk_id, content_hash, COALESCE(length(embedding_blob), 0)
		FROM rag_chunks
		WHERE repo = ?
	`, repo)
	if err != nil {
		return nil, fmt.Errorf("rag: query existing chunks for %q: %w", repo, err)
	}
	defer rows.Close()

	meta := make(map[string]existingChunkMeta)
	for rows.Next() {
		var (
			id   string
			item existingChunkMeta
		)
		if err := rows.Scan(&id, &item.hash, &item.blobLen); err != nil {
			return nil, fmt.Errorf("rag: scan existing chunk meta: %w", err)
		}
		meta[id] = item
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("rag: iterate existing chunk meta: %w", err)
	}
	return meta, nil
}

func (e *Engine) searchLexical(ctx context.Context, repo, query string, limit int) ([]rankedChunk, error) {
	sanitized := SanitizeFTS5Query(query)
	if sanitized == "" {
		return nil, nil
	}

	rows, err := e.store.DB().QueryContext(ctx, `
		SELECT c.chunk_id, c.citation_id, c.source_type, c.title, c.content, bm25(rag_chunks_fts) AS rank_score
		FROM rag_chunks_fts
		JOIN rag_chunks c ON c.chunk_id = rag_chunks_fts.chunk_id
		WHERE rag_chunks_fts MATCH ? AND rag_chunks_fts.repo = ?
		ORDER BY rank_score ASC, c.chunk_id ASC
		LIMIT ?
	`, sanitized, repo, limit)
	if err != nil {
		return nil, fmt.Errorf("rag: fts5 lexical search: %w", err)
	}
	defer rows.Close()

	var hits []rankedChunk
	for rows.Next() {
		var h rankedChunk
		if err := rows.Scan(&h.chunkID, &h.citationID, &h.sourceType, &h.title, &h.content, &h.score); err != nil {
			return nil, fmt.Errorf("rag: scan fts5 hit: %w", err)
		}
		hits = append(hits, h)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("rag: iterate fts5 hits: %w", err)
	}
	return hits, nil
}

func (e *Engine) searchVector(ctx context.Context, repo, query string, limit int) ([]rankedChunk, error) {
	if strings.TrimSpace(query) == "" {
		return nil, nil
	}
	vecs, err := e.embedder.Embed(ctx, []string{query})
	if err != nil {
		return nil, fmt.Errorf("rag: embed query: %w", err)
	}
	if len(vecs) != 1 || len(vecs[0]) == 0 {
		return nil, fmt.Errorf("rag: embed query returned %d vectors (dim=%d), want 1 non-empty vector", len(vecs), firstDim(vecs))
	}
	queryVec := vecs[0]
	if vectorNorm(queryVec) == 0 {
		return nil, nil
	}

	rows, err := e.store.DB().QueryContext(ctx, `
		SELECT chunk_id, citation_id, source_type, title, content, embedding_blob
		FROM rag_chunks
		WHERE repo = ? AND embedding_blob IS NOT NULL AND length(embedding_blob) > 0
	`, repo)
	if err != nil {
		return nil, fmt.Errorf("rag: query vector chunks for %q: %w", repo, err)
	}
	defer rows.Close()

	var hits []rankedChunk
	for rows.Next() {
		var (
			h    rankedChunk
			blob []byte
		)
		if err := rows.Scan(&h.chunkID, &h.citationID, &h.sourceType, &h.title, &h.content, &blob); err != nil {
			return nil, fmt.Errorf("rag: scan vector chunk: %w", err)
		}
		vec, ok := decodeFloat32s(blob)
		if !ok || len(vec) != len(queryVec) {
			continue
		}
		sim, ok := cosineSimilarity(queryVec, vec)
		if !ok {
			continue
		}
		h.score = sim
		hits = append(hits, h)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("rag: iterate vector chunks: %w", err)
	}

	sort.Slice(hits, func(i, j int) bool {
		if hits[i].score != hits[j].score {
			return hits[i].score > hits[j].score
		}
		return hits[i].chunkID < hits[j].chunkID
	})
	if len(hits) > limit {
		hits = hits[:limit]
	}
	return hits, nil
}

func fuseAndDedupe(lexicalHits, vectorHits []rankedChunk, hybrid bool, topK int) []SearchResult {
	fused := make(map[string]*rankedChunk, len(lexicalHits)+len(vectorHits))
	addRank := func(hit rankedChunk, rank int, weight float64) {
		entry, ok := fused[hit.chunkID]
		if !ok {
			cp := hit
			cp.score = 0
			entry = &cp
			fused[hit.chunkID] = entry
		}
		entry.score += weight / (rrfK + float64(rank))
	}

	lexWeight := 1.0
	if hybrid {
		lexWeight = rrfLexicalWeight
	}
	for i, hit := range lexicalHits {
		addRank(hit, i+1, lexWeight)
	}
	if hybrid {
		for i, hit := range vectorHits {
			addRank(hit, i+1, rrfVectorWeight)
		}
	}

	bestByCitation := make(map[string]*rankedChunk, len(fused))
	for _, entry := range fused {
		prev, ok := bestByCitation[entry.citationID]
		if !ok || entry.score > prev.score || (entry.score == prev.score && entry.chunkID < prev.chunkID) {
			bestByCitation[entry.citationID] = entry
		}
	}

	ordered := make([]*rankedChunk, 0, len(bestByCitation))
	for _, entry := range bestByCitation {
		ordered = append(ordered, entry)
	}
	sort.Slice(ordered, func(i, j int) bool {
		if ordered[i].score != ordered[j].score {
			return ordered[i].score > ordered[j].score
		}
		return ordered[i].citationID < ordered[j].citationID
	})
	if len(ordered) > topK {
		ordered = ordered[:topK]
	}

	results := make([]SearchResult, len(ordered))
	for i, item := range ordered {
		results[i] = SearchResult{
			CitationID: item.citationID,
			SourceType: item.sourceType,
			Title:      item.title,
			Snippet:    buildSnippet(item.content, snippetMaxRunes),
			Score:      item.score,
		}
	}
	return results
}

func encodeFloat32s(vec []float32) []byte {
	buf := make([]byte, len(vec)*4)
	for i, v := range vec {
		binary.LittleEndian.PutUint32(buf[i*4:], math.Float32bits(v))
	}
	return buf
}

func decodeFloat32s(blob []byte) ([]float32, bool) {
	if len(blob) == 0 || len(blob)%4 != 0 {
		return nil, false
	}
	vec := make([]float32, len(blob)/4)
	for i := range vec {
		vec[i] = math.Float32frombits(binary.LittleEndian.Uint32(blob[i*4:]))
	}
	return vec, true
}

func vectorNorm(v []float32) float64 {
	var sum float64
	for _, x := range v {
		fx := float64(x)
		sum += fx * fx
	}
	if math.IsNaN(sum) || math.IsInf(sum, 0) {
		return 0
	}
	norm := math.Sqrt(sum)
	if math.IsNaN(norm) || math.IsInf(norm, 0) {
		return 0
	}
	return norm
}

func cosineSimilarity(a, b []float32) (float64, bool) {
	if len(a) == 0 || len(a) != len(b) {
		return 0, false
	}
	var dot, normA, normB float64
	for i := range a {
		fa := float64(a[i])
		fb := float64(b[i])
		dot += fa * fb
		normA += fa * fa
		normB += fb * fb
	}
	if math.IsNaN(dot) || math.IsInf(dot, 0) ||
		math.IsNaN(normA) || math.IsInf(normA, 0) ||
		math.IsNaN(normB) || math.IsInf(normB, 0) ||
		normA == 0 || normB == 0 {
		return 0, false
	}
	sim := dot / (math.Sqrt(normA) * math.Sqrt(normB))
	if math.IsNaN(sim) || math.IsInf(sim, 0) {
		return 0, false
	}
	return sim, true
}

func buildSnippet(content string, maxRunes int) string {
	collapsed := strings.Join(strings.Fields(content), " ")
	runes := []rune(collapsed)
	if len(runes) <= maxRunes {
		return collapsed
	}
	cut := maxRunes
	floor := maxRunes / 2
	for i := maxRunes; i > floor; i-- {
		if unicode.IsSpace(runes[i-1]) {
			cut = i
			break
		}
	}
	return strings.TrimSpace(string(runes[:cut])) + "..."
}

func firstDim(vecs [][]float32) int {
	if len(vecs) == 0 {
		return 0
	}
	return len(vecs[0])
}
