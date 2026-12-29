//go:build linux || darwin

package agy

import (
	"cmp"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/openvandra/vandra-agy-plugin/internal/rpc"
)

const (
	transfersDirName    = "transfers"
	transferLockFile    = "transfer.lock"
	transferStagePrefix = ".transfer-"
	transferLockTimeout = 2 * time.Second
	sqliteCopyTimeout   = 15 * time.Second
	maxBrainFiles       = 10000
	maxAnnotationBytes  = 64 << 20
)

var maxBrainBytes int64 = 512 << 20

type transferState string

const (
	stateStaging  transferState = "staging"
	statePrepared transferState = "prepared"
	stateCleaning transferState = "cleaning"
)

type transferRecord struct {
	Owner    string                     `json:"owner"`
	Pending  *pendingTransfer           `json:"pending,omitempty"`
	Accounts map[string]sessionSnapshot `json:"accounts,omitempty"`
	Active   *activeTransfer            `json:"active,omitempty"`
	Clean    []cleanupEntry             `json:"clean,omitempty"`
}

type pendingTransfer struct {
	From string `json:"from"`
	To   string `json:"to"`
}

type sessionSnapshot struct {
	DBHash     string            `json:"db_hash,omitempty"`
	AnnHash    string            `json:"ann_hash,omitempty"`
	BrainFiles map[string]string `json:"brain_files,omitempty"`
}

type transferFile struct {
	Rel           string `json:"rel"`
	ExistedBefore bool   `json:"existed_before,omitempty"`
	BeforeHash    string `json:"before_hash,omitempty"`
	AfterHash     string `json:"after_hash,omitempty"`
}

type activeTransfer struct {
	Op       string           `json:"op"`
	From     string           `json:"from"`
	To       string           `json:"to"`
	StageDir string           `json:"stage_dir"`
	State    transferState    `json:"state"`
	Files    []transferFile   `json:"files,omitempty"`
	ToSnap   *sessionSnapshot `json:"to_snap,omitempty"`
}

type cleanupEntry struct {
	Op       string `json:"op"`
	To       string `json:"to"`
	StageDir string `json:"stage_dir"`
}

func validNativeID(native string) bool {
	return validAccountID(native)
}

func validStageDir(op, name string) bool {
	if len(op) != 16 || name != transferStagePrefix+op {
		return false
	}
	for _, r := range op {
		ok := (r >= '0' && r <= '9') || (r >= 'a' && r <= 'f')
		if !ok {
			return false
		}
	}
	return true
}

func validTransferRel(native, rel string) bool {
	if !validNativeID(native) || rel == "" || strings.HasPrefix(rel, "/") || strings.Contains(rel, `\`) {
		return false
	}
	parts := strings.Split(rel, "/")
	for _, part := range parts {
		if part == "" || part == "." || part == ".." {
			return false
		}
	}
	switch rel {
	case "conversations/" + native + ".db", "conversations/" + native + ".db-wal",
		"conversations/" + native + ".db-shm", "annotations/" + native + ".pbtxt":
		return true
	}
	return len(parts) >= 3 && parts[0] == "brain" && parts[1] == native
}

func maxBytesForRel(rel string) int64 {
	if strings.HasPrefix(rel, "conversations/") {
		return 0
	}
	if strings.HasPrefix(rel, "annotations/") {
		return maxAnnotationBytes
	}
	return maxBrainBytes
}

func (p *Plugin) handleAccountTransfer(ctx context.Context, params json.RawMessage) error {
	var in struct {
		Native       string `json:"native"`
		FromProvider string `json:"fromProvider"`
		ToProvider   string `json:"toProvider"`
	}
	if err := rpc.Decode(params, &in); err != nil {
		return err
	}
	return p.accountTransfer(ctx, in.Native, in.FromProvider, in.ToProvider)
}

func (p *Plugin) handleAccountTransferFinish(ctx context.Context, params json.RawMessage) error {
	var in struct {
		Native       string `json:"native"`
		FromProvider string `json:"fromProvider"`
		ToProvider   string `json:"toProvider"`
		Commit       bool   `json:"commit"`
	}
	if err := rpc.Decode(params, &in); err != nil {
		return err
	}
	return p.accountTransferFinish(ctx, in.Native, in.FromProvider, in.ToProvider, in.Commit)
}

func (p *Plugin) transferPath(name string) (string, error) {
	if p.dir == "" {
		return "", errors.New("agy: plugin directory not configured")
	}
	dir, err := ensureDirChain(p.dir, transfersDirName)
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, name), nil
}

func pollLock(ctx context.Context, timeout time.Duration, busyErr error, try func() (*os.File, error)) (*os.File, error) {
	limit, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	for limit.Err() == nil {
		f, err := try()
		if err == nil || !errors.Is(err, busyErr) {
			return f, err
		}
		select {
		case <-limit.Done():
		case <-time.After(20 * time.Millisecond):
		}
	}
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	return nil, busyErr
}

func (p *Plugin) tryLockTransfer() (*os.File, error) {
	lockPath, err := p.transferPath(transferLockFile)
	if err != nil {
		return nil, err
	}
	f, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		_ = f.Close()
		if errors.Is(err, syscall.EWOULDBLOCK) {
			return nil, errTransferBusy
		}
		return nil, err
	}
	return f, nil
}

func readTransferRecord(path string) (*transferRecord, bool, error) {
	b, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return &transferRecord{Accounts: map[string]sessionSnapshot{}}, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	var rec transferRecord
	if err := json.Unmarshal(b, &rec); err != nil {
		return nil, false, err
	}
	if rec.Accounts == nil {
		rec.Accounts = map[string]sessionSnapshot{}
	}
	return &rec, true, nil
}

func writeTransferRecord(path string, rec *transferRecord) error {
	b, err := json.Marshal(rec)
	if err != nil {
		return err
	}
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".tmp-*")
	if err != nil {
		return err
	}
	name := tmp.Name()
	_, werr := tmp.Write(b)
	if err := errors.Join(tmp.Chmod(0o600), werr, tmp.Sync(), tmp.Close()); err != nil {
		_ = os.Remove(name)
		return err
	}
	if err := os.Rename(name, path); err != nil {
		_ = os.Remove(name)
		return err
	}
	_ = fsyncDir(dir)
	return nil
}

func (p *Plugin) forEachTransferRecord(fn func(native, path string)) {
	dir := filepath.Join(p.dir, transfersDirName)
	entries, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	for _, e := range entries {
		if !e.IsDir() && strings.HasSuffix(e.Name(), ".json") {
			if native := strings.TrimSuffix(e.Name(), ".json"); validNativeID(native) {
				fn(native, filepath.Join(dir, e.Name()))
			}
		}
	}
}

func (p *Plugin) recoverAllTransfers() {
	if p.dir == "" {
		return
	}
	lock, err := p.tryLockTransfer()
	if err != nil {
		return
	}
	defer func() { _ = lock.Close() }()
	p.forEachTransferRecord(func(native, _ string) {
		_ = p.recoverSessionLocked(context.Background(), native)
	})
}

func (p *Plugin) discardDeletedAccountTransfers(ctx context.Context, deletedID string) {
	if p.dir == "" || !validAccountID(deletedID) {
		return
	}
	lock, err := pollLock(ctx, transferLockTimeout, errTransferBusy, p.tryLockTransfer)
	if err != nil {
		return
	}
	defer func() { _ = lock.Close() }()
	p.forEachTransferRecord(func(_, path string) {
		if rec, ok, err := readTransferRecord(path); err == nil && ok && pruneDeletedTarget(rec, deletedID) {
			_ = writeTransferRecord(path, rec)
		}
	})
}

func pruneDeletedTarget(rec *transferRecord, targetID string) bool {
	changed := false
	if rec.Active != nil && rec.Active.To == targetID {
		rec.Active, changed = nil, true
	}
	if rec.Pending != nil && rec.Pending.To == targetID {
		rec.Pending, changed = nil, true
	}
	if _, ok := rec.Accounts[targetID]; ok {
		delete(rec.Accounts, targetID)
		changed = true
	}
	if n := len(rec.Clean); n > 0 {
		rec.Clean = slices.DeleteFunc(rec.Clean, func(c cleanupEntry) bool { return c.To == targetID })
		changed = changed || len(rec.Clean) != n
	}
	return changed
}

func (p *Plugin) accountTransfer(ctx context.Context, native, fromID, toID string) error {
	if !validNativeID(native) {
		return errors.New("agy: invalid native session id")
	}
	if (fromID != "" && !validAccountID(fromID)) || (toID != "" && !validAccountID(toID)) {
		return errors.New("agy: invalid account id")
	}
	if fromID == toID {
		return nil
	}
	p.mu.Lock()
	closed := p.closed
	p.mu.Unlock()
	if closed || p.dir == "" {
		return errors.New("agy: plugin is closed")
	}

	xlock, err := pollLock(ctx, transferLockTimeout, errTransferBusy, p.tryLockTransfer)
	if err != nil {
		return err
	}
	defer func() { _ = xlock.Close() }()

	if err := p.recoverSessionLocked(ctx, native); err != nil {
		return err
	}

	ids := []string{fromID, toID}
	slices.Sort(ids)
	var locks []*os.File
	defer func() {
		for i := len(locks) - 1; i >= 0; i-- {
			releaseAccount(locks[i])
		}
	}()
	for _, id := range ids {
		if id == "" {
			continue
		}
		lock, err := p.lockAccountDirRead(ctx, id)
		if err != nil {
			return err
		}
		locks = append(locks, lock)
	}

	if err := p.quiesceNativeSession(ctx, native); err != nil {
		return err
	}
	srcDir, err := p.accountCLIDir(fromID, false)
	if err != nil {
		return err
	}
	dstDir, err := p.accountCLIDir(toID, true)
	if err != nil {
		return err
	}
	return p.transferSessionLocked(ctx, native, fromID, toID, srcDir, dstDir)
}

func (p *Plugin) accountTransferFinish(ctx context.Context, native, fromID, toID string, commit bool) error {
	if !validNativeID(native) {
		return errors.New("agy: invalid native session id")
	}
	if fromID == toID {
		return nil
	}
	xlock, err := pollLock(ctx, transferLockTimeout, errTransferBusy, p.tryLockTransfer)
	if err != nil {
		return err
	}
	defer func() { _ = xlock.Close() }()

	recPath, err := p.transferPath(native + ".json")
	if err != nil {
		return err
	}
	rec, ok, err := readTransferRecord(recPath)
	if err != nil || !ok {
		return err
	}
	changed := p.retryCleanups(rec)
	if rec.Pending != nil && rec.Pending.From == fromID && rec.Pending.To == toID {
		if commit {
			rec.Owner = toID
		}
		rec.Pending, changed = nil, true
	}
	if rec.Active != nil && rec.Active.From == fromID && rec.Active.To == toID && rec.Active.State == stateCleaning {
		p.finishCleanup(rec)
		changed = true
	}
	if changed {
		return writeTransferRecord(recPath, rec)
	}
	return nil
}

func (p *Plugin) lockAccountDirRead(ctx context.Context, id string) (*os.File, error) {
	if !validAccountID(id) || p.dir == "" {
		return nil, errors.New("agy: invalid account directory")
	}
	p.mu.Lock()
	closed, busy := p.closed, p.deleting[id] || p.signing[id] != nil
	var exists bool
	var err error
	if !closed && !busy {
		exists, err = verifyRealDirChain(p.dir, "accounts", id)
	}
	p.mu.Unlock()
	if closed {
		return nil, errors.New("agy: plugin is closed")
	}
	if busy {
		return nil, errAccountBusy
	}
	if err != nil {
		return nil, err
	}
	if !exists {
		return nil, fmt.Errorf("agy: account directory not found: %w", os.ErrNotExist)
	}
	dir := filepath.Join(p.dir, "accounts", id)
	return pollLock(ctx, time.Second, errAccountBusy, func() (*os.File, error) {
		return tryAccountLock(dir, syscall.LOCK_SH)
	})
}

// quiesceNativeSession ensures no active turn is running for native and stops
// any idle herdr-core terminal holding its SQLite database open.
func (p *Plugin) quiesceNativeSession(ctx context.Context, native string) error {
	var toKill []string
	p.mu.Lock()
	for _, st := range p.sessions {
		if st.native != native {
			continue
		}
		if st.turning {
			p.mu.Unlock()
			return errAccountBusy
		}
		if st.termAddr != "" {
			toKill = append(toKill, st.termAddr)
			st.termAddr = ""
			st.launchedBypass = false
		}
	}
	p.mu.Unlock()
	for _, addr := range toKill {
		if p.backend != nil {
			_ = p.backend.Kill(ctx, addr)
		}
	}
	return nil
}

func (p *Plugin) accountCLIDir(id string, ensure bool) (string, error) {
	if id == "" {
		fi, err := os.Lstat(p.appDataDir)
		if errors.Is(err, os.ErrNotExist) && ensure {
			if err = os.MkdirAll(p.appDataDir, 0o700); err == nil {
				fi, err = os.Lstat(p.appDataDir)
			}
		}
		if err != nil {
			return "", err
		}
		if fi.Mode()&os.ModeSymlink != 0 || !fi.IsDir() {
			return "", errors.New("agy: default account path is not a real directory")
		}
		return p.appDataDir, nil
	}
	if ensure {
		return ensureDirChain(p.dir, "accounts", id, "home", ".gemini", "antigravity-cli")
	}
	ok, err := verifyRealDirChain(p.dir, "accounts", id, "home", ".gemini", "antigravity-cli")
	if err != nil {
		return "", err
	}
	if !ok {
		return "", fmt.Errorf("agy: account directory not found: %w", os.ErrNotExist)
	}
	return filepath.Join(p.dir, "accounts", id, "home", ".gemini", "antigravity-cli"), nil
}

func (p *Plugin) transferSessionLocked(ctx context.Context, native, fromID, toID, srcDir, dstDir string) error {
	srcRoot, err := os.OpenRoot(srcDir)
	if err != nil {
		return err
	}
	defer func() { _ = srcRoot.Close() }()
	dstRoot, err := os.OpenRoot(dstDir)
	if err != nil {
		return err
	}
	defer func() { _ = dstRoot.Close() }()

	dbRel := "conversations/" + native + ".db"
	if _, err := statRealRegular(srcRoot, filepath.FromSlash(dbRel)); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return errors.New("agy: source session database not found")
		}
		return err
	}
	if _, err := srcRoot.Lstat(filepath.FromSlash(dbRel + "-journal")); err == nil {
		return errors.New("agy: session database has an active rollback journal; refusing transfer")
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	for _, suf := range []string{"-wal", "-shm"} {
		if _, err := statRealRegular(srcRoot, filepath.FromSlash(dbRel+suf)); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}

	recPath, err := p.transferPath(native + ".json")
	if err != nil {
		return err
	}
	rec, _, err := readTransferRecord(recPath)
	if err != nil {
		return err
	}
	if rec.Owner == "" {
		rec.Owner = fromID
	}

	var rnd [8]byte
	if _, err := rand.Read(rnd[:]); err != nil {
		return err
	}
	op := hex.EncodeToString(rnd[:])
	stageRel := transferStagePrefix + op
	stageAbs := filepath.Join(dstDir, stageRel)

	rec.Active = &activeTransfer{Op: op, From: fromID, To: toID, StageDir: stageRel, State: stateStaging}
	if err := writeTransferRecord(recPath, rec); err != nil {
		return err
	}
	if err := dstRoot.Mkdir(stageRel, 0o700); err != nil {
		rec.Active = nil
		_ = writeTransferRecord(recPath, rec)
		return err
	}
	prepared := false
	defer func() {
		if !prepared && rec.Active != nil && rec.Active.State == stateStaging {
			p.finishCleanup(rec)
			_ = writeTransferRecord(recPath, rec)
		}
	}()

	_, srcSnap, stagedHashes, err := p.scanSession(ctx, srcRoot, native, stageAbs, filepath.Join(stageAbs, ".scratch"))
	_ = os.RemoveAll(filepath.Join(stageAbs, ".scratch"))
	if err != nil {
		return err
	}

	installedSnap := sessionSnapshot{DBHash: srcSnap.DBHash, AnnHash: srcSnap.AnnHash, BrainFiles: maps.Clone(srcSnap.BrainFiles)}
	hasDst, dstSnap, dstRawHashes, err := p.scanSession(ctx, dstRoot, native, "", filepath.Join(stageAbs, ".inspect"))
	_ = os.RemoveAll(filepath.Join(stageAbs, ".inspect"))
	if err != nil {
		return err
	}
	if hasDst && (!targetMatchesRecorded(dstSnap, srcSnap) || len(dstSnap.BrainFiles) != len(srcSnap.BrainFiles)) {
		prev, known := rec.Accounts[toID]
		if !known {
			return errors.New("agy: target account already has conflicting files for this session")
		}
		if !targetMatchesRecorded(dstSnap, prev) {
			return errors.New("agy: target account files were modified since last transfer; refusing to overwrite")
		}
		for sub, h := range dstSnap.BrainFiles {
			if _, inSrc := installedSnap.BrainFiles[sub]; !inSrc {
				if installedSnap.BrainFiles == nil {
					installedSnap.BrainFiles = map[string]string{}
				}
				installedSnap.BrainFiles[sub] = h
			}
		}
		if dstSnap.AnnHash != "" && installedSnap.AnnHash == "" {
			installedSnap.AnnHash = dstSnap.AnnHash
		}
	}

	files, err := buildTransferFiles(native, stagedHashes, dstRawHashes)
	if err != nil {
		return err
	}

	rec.Owner = fromID
	rec.Pending = &pendingTransfer{From: fromID, To: toID}
	rec.Accounts[fromID] = sessionSnapshot{DBHash: srcSnap.DBHash, AnnHash: srcSnap.AnnHash, BrainFiles: maps.Clone(srcSnap.BrainFiles)}
	rec.Active = &activeTransfer{
		Op: op, From: fromID, To: toID, StageDir: stageRel,
		State: statePrepared, Files: files, ToSnap: &installedSnap,
	}
	if err := writeTransferRecord(recPath, rec); err != nil {
		return err
	}
	prepared = true
	return p.applyPreparedLocked(dstRoot, dstDir, native, recPath, rec)
}

func (p *Plugin) recoverSessionLocked(ctx context.Context, native string) error {
	recPath, err := p.transferPath(native + ".json")
	if err != nil {
		return err
	}
	rec, ok, err := readTransferRecord(recPath)
	if err != nil || !ok {
		return err
	}
	changed := p.retryCleanups(rec)
	if rec.Active == nil {
		if changed {
			return writeTransferRecord(recPath, rec)
		}
		return nil
	}
	act := rec.Active
	if !validStageDir(act.Op, act.StageDir) {
		return errors.New("agy: invalid transfer stage directory in recovery manifest")
	}
	switch act.State {
	case stateStaging:
		p.finishCleanup(rec)
		return writeTransferRecord(recPath, rec)
	case stateCleaning:
		p.finishCleanup(rec)
		return writeTransferRecord(recPath, rec)
	case statePrepared:
		if err := p.quiesceNativeSession(ctx, native); err != nil {
			return err
		}
		dstDir, err := p.accountCLIDir(act.To, true)
		if err != nil {
			return err
		}
		dstRoot, err := os.OpenRoot(dstDir)
		if err != nil {
			return err
		}
		defer func() { _ = dstRoot.Close() }()
		return p.applyPreparedLocked(dstRoot, dstDir, native, recPath, rec)
	default:
		return fmt.Errorf("agy: unknown transfer state %q", act.State)
	}
}

func (p *Plugin) applyPreparedLocked(dstRoot *os.Root, dstDir, native, recPath string, rec *transferRecord) error {
	act := rec.Active
	if act == nil || !validStageDir(act.Op, act.StageDir) {
		return errors.New("agy: invalid prepared transfer manifest")
	}
	if _, err := dstRoot.Lstat(filepath.FromSlash("conversations/" + native + ".db-journal")); err == nil {
		return errors.New("agy: recovery conflict: target rollback journal present; both copies preserved")
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}

	for _, tf := range act.Files {
		if !validTransferRel(native, tf.Rel) {
			return fmt.Errorf("agy: invalid transfer path %q", tf.Rel)
		}
		fsRel := filepath.FromSlash(tf.Rel)
		if tf.AfterHash == "" {
			// Sidecar (-wal/-shm): remove if present and unchanged (or already gone).
			if _, err := statRealRegular(dstRoot, fsRel); err == nil {
				_ = dstRoot.Remove(fsRel)
			}
			continue
		}
		stageFileRel := filepath.Join(act.StageDir, fsRel)
		curExists, curHash, err := statAndHashOptional(dstRoot, tf.Rel)
		if err != nil {
			return err
		}
		if curExists && curHash == tf.AfterHash {
			// Already installed on an earlier attempt.
			continue
		}
		if curExists && (!tf.ExistedBefore || curHash != tf.BeforeHash) {
			return fmt.Errorf("agy: recovery conflict on %s: target modified externally; both copies preserved", tf.Rel)
		}
		if err := ensureRealSubdirs(dstRoot, filepath.Dir(fsRel)); err != nil {
			return err
		}
		if err := dstRoot.Rename(stageFileRel, fsRel); err != nil {
			return err
		}
		_ = fsyncDir(filepath.Join(dstDir, filepath.Dir(fsRel)))
	}

	if act.ToSnap != nil {
		rec.Accounts[act.To] = *act.ToSnap
	}
	act.State = stateCleaning
	if err := writeTransferRecord(recPath, rec); err != nil {
		return err
	}
	return nil
}

func (p *Plugin) finishCleanup(rec *transferRecord) {
	if rec.Active == nil {
		return
	}
	entry := cleanupEntry{Op: rec.Active.Op, To: rec.Active.To, StageDir: rec.Active.StageDir}
	rec.Active = nil
	if !p.removeStageEntry(entry) {
		rec.Clean = append(rec.Clean, entry)
	}
}

func (p *Plugin) retryCleanups(rec *transferRecord) bool {
	if len(rec.Clean) == 0 {
		return false
	}
	var kept []cleanupEntry
	changed := false
	for _, c := range rec.Clean {
		if p.removeStageEntry(c) {
			changed = true
		} else {
			kept = append(kept, c)
		}
	}
	rec.Clean = kept
	return changed
}

func (p *Plugin) removeStageEntry(c cleanupEntry) bool {
	if !validStageDir(c.Op, c.StageDir) {
		return true
	}
	dstDir, err := p.accountCLIDir(c.To, false)
	if err != nil {
		return errors.Is(err, os.ErrNotExist)
	}
	root, err := os.OpenRoot(dstDir)
	if err != nil {
		return errors.Is(err, os.ErrNotExist)
	}
	defer func() { _ = root.Close() }()
	err = root.RemoveAll(c.StageDir)
	return err == nil || errors.Is(err, os.ErrNotExist)
}

func targetMatchesRecorded(cur, prev sessionSnapshot) bool {
	if cur.DBHash != prev.DBHash {
		return false
	}
	if cur.AnnHash != "" && cur.AnnHash != prev.AnnHash {
		return false
	}
	for sub, h := range cur.BrainFiles {
		if ph, ok := prev.BrainFiles[sub]; ok && ph != h {
			return false
		}
	}
	return true
}

func buildTransferFiles(native string, stagedHashes, dstRawHashes map[string]string) ([]transferFile, error) {
	keys := slices.Collect(maps.Keys(stagedHashes))
	rank := func(rel string) int {
		if strings.HasPrefix(rel, "conversations/") {
			return 0
		}
		if strings.HasPrefix(rel, "brain/") {
			return 1
		}
		return 2
	}
	slices.SortFunc(keys, func(a, b string) int {
		return cmp.Or(cmp.Compare(rank(a), rank(b)), strings.Compare(a, b))
	})
	files := make([]transferFile, 0, len(keys)+2)
	add := func(rel, afterHash string) error {
		if !validTransferRel(native, rel) {
			return fmt.Errorf("agy: invalid transfer path %q", rel)
		}
		tf := transferFile{Rel: rel, AfterHash: afterHash}
		if h, ok := dstRawHashes[rel]; ok {
			tf.ExistedBefore, tf.BeforeHash = true, h
		}
		files = append(files, tf)
		return nil
	}
	for _, suf := range []string{"-wal", "-shm"} {
		if err := add("conversations/"+native+".db"+suf, ""); err != nil {
			return nil, err
		}
	}
	for _, rel := range keys {
		if err := add(rel, stagedHashes[rel]); err != nil {
			return nil, err
		}
	}
	return files, nil
}

func (p *Plugin) scanSession(ctx context.Context, root *os.Root, native, stageAbs, scratchDir string) (exists bool, snap sessionSnapshot, rawHashes map[string]string, err error) {
	rawHashes = map[string]string{}
	dbRel := "conversations/" + native + ".db"
	dstDB := filepath.Join(scratchDir, "dst.db")
	if stageAbs != "" {
		dstDB = filepath.Join(stageAbs, "conversations", native+".db")
	}
	dbExists, dbRawHash, err := p.snapshotSessionDB(ctx, root, native, dstDB, filepath.Join(scratchDir, "wal"), stageAbs == "")
	if err != nil {
		return false, snap, nil, err
	}
	if dbExists {
		exists = true
		if snap.DBHash, err = hashPath(nil, dstDB, 0, true); err != nil {
			return false, snap, nil, err
		}
		if stageAbs != "" {
			if rawHashes[dbRel], err = hashPath(nil, dstDB, 0, false); err != nil {
				return false, snap, nil, err
			}
		} else {
			rawHashes[dbRel] = dbRawHash
		}
	}

	brainRel := filepath.Join("brain", native)
	if fi, err := root.Lstat(brainRel); err == nil {
		if fi.Mode()&os.ModeSymlink != 0 || !fi.IsDir() {
			return false, snap, nil, fmt.Errorf("agy: %s is not a real directory", brainRel)
		}
		exists = true
		stageBrain := ""
		if stageAbs != "" {
			stageBrain = filepath.Join(stageAbs, brainRel)
			if err := os.MkdirAll(stageBrain, 0o700); err != nil {
				return false, snap, nil, err
			}
		}
		if snap.BrainFiles, err = walkBrainTree(root, native, brainRel, stageBrain); err != nil {
			return false, snap, nil, err
		}
		for sub, h := range snap.BrainFiles {
			rawHashes["brain/"+native+"/"+sub] = h
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return false, snap, nil, err
	}

	annRel := "annotations/" + native + ".pbtxt"
	if fi, err := statRealRegular(root, filepath.FromSlash(annRel)); err == nil {
		exists = true
		if fi.Size() > maxAnnotationBytes {
			return false, snap, nil, errors.New("agy: annotations file exceeds size limit")
		}
		if stageAbs != "" {
			if err := os.MkdirAll(filepath.Join(stageAbs, "annotations"), 0o700); err != nil {
				return false, snap, nil, err
			}
			if snap.AnnHash, err = copyFileTo(root, filepath.FromSlash(annRel), filepath.Join(stageAbs, filepath.FromSlash(annRel)), maxAnnotationBytes); err != nil {
				return false, snap, nil, err
			}
		} else if snap.AnnHash, err = hashPath(root, filepath.FromSlash(annRel), maxAnnotationBytes, false); err != nil {
			return false, snap, nil, err
		}
		rawHashes[annRel] = snap.AnnHash
	} else if !errors.Is(err, os.ErrNotExist) {
		return false, snap, nil, err
	}
	return exists, snap, rawHashes, nil
}

// snapshotSessionDB creates a canonical standalone SQLite copy of
// conversations/<native>.db at dstDB without ever opening or mutating root's
// live database file directly.
func (p *Plugin) snapshotSessionDB(ctx context.Context, root *os.Root, native, dstDB, walScratch string, readOnlyInspect bool) (exists bool, liveRawHash string, err error) {
	dbRel := filepath.FromSlash("conversations/" + native + ".db")
	if _, err := statRealRegular(root, dbRel); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return false, "", nil
		}
		return false, "", err
	}
	if err := os.MkdirAll(filepath.Dir(dstDB), 0o700); err != nil {
		return false, "", err
	}
	if err := os.MkdirAll(walScratch, 0o700); err != nil {
		return false, "", err
	}
	defer func() { _ = os.RemoveAll(walScratch) }()

	scratchDB := filepath.Join(walScratch, "src.db")
	rawHash, err := copyFileTo(root, dbRel, scratchDB, 0)
	if err != nil {
		return false, "", err
	}
	hasWAL := false
	for _, suf := range []string{"-wal", "-shm"} {
		rel := filepath.FromSlash("conversations/" + native + ".db" + suf)
		if _, statErr := statRealRegular(root, rel); statErr == nil {
			if suf == "-wal" {
				hasWAL = true
			}
			if _, cerr := copyFileTo(root, rel, scratchDB+suf, 0); cerr != nil {
				return false, "", cerr
			}
		} else if !errors.Is(statErr, os.ErrNotExist) {
			return false, "", statErr
		}
	}

	if sqliteBin, lookErr := exec.LookPath("sqlite3"); lookErr == nil {
		vctx, cancel := context.WithTimeout(ctx, sqliteCopyTimeout)
		defer cancel()
		escapedDst := strings.ReplaceAll(dstDB, "'", "''")
		cmd := exec.CommandContext(vctx, sqliteBin, scratchDB, fmt.Sprintf("VACUUM INTO '%s';", escapedDst))
		if out, verr := cmd.CombinedOutput(); verr == nil {
			_ = os.Chmod(dstDB, 0o600)
			if readOnlyInspect {
				return true, rawHash, nil
			}
			return true, rawHash, nil
		} else if hasWAL {
			return false, "", fmt.Errorf("agy: sqlite VACUUM INTO failed: %v (%s)", verr, strings.TrimSpace(string(out)))
		}
	} else if hasWAL {
		return false, "", errors.New("agy: sqlite3 is required to transfer a WAL-mode session database")
	}

	// Fallback for non-WAL or non-SQLite test databases when VACUUM INTO is unavailable.
	if _, err := copyFileTo(nil, scratchDB, dstDB, 0); err != nil {
		return false, "", err
	}
	return true, rawHash, nil
}

func statRealRegular(root *os.Root, rel string) (os.FileInfo, error) {
	fi, err := root.Lstat(rel)
	if err != nil {
		return nil, err
	}
	if fi.Mode()&os.ModeSymlink != 0 || !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("agy: %s is not a regular file", rel)
	}
	return fi, nil
}

func statAndHashOptional(root *os.Root, rel string) (bool, string, error) {
	fsRel := filepath.FromSlash(rel)
	if _, err := statRealRegular(root, fsRel); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return false, "", nil
		}
		return false, "", err
	}
	h, err := hashPath(root, fsRel, maxBytesForRel(rel), false)
	if err != nil {
		return false, "", err
	}
	return true, h, nil
}

func ensureRealSubdirs(root *os.Root, rel string) error {
	if rel == "" || rel == "." {
		return nil
	}
	parts := strings.Split(filepath.ToSlash(rel), "/")
	cur := ""
	for _, part := range parts {
		if part == "" || part == "." {
			continue
		}
		if cur == "" {
			cur = part
		} else {
			cur = filepath.Join(cur, part)
		}
		fi, err := root.Lstat(cur)
		if errors.Is(err, os.ErrNotExist) {
			if mkErr := root.Mkdir(cur, 0o700); mkErr != nil && !errors.Is(mkErr, os.ErrExist) {
				return mkErr
			}
			fi, err = root.Lstat(cur)
		}
		if err != nil {
			return err
		}
		if fi.Mode()&os.ModeSymlink != 0 || !fi.IsDir() {
			return fmt.Errorf("agy: %s is not a real directory", cur)
		}
	}
	return nil
}

func walkBrainTree(root *os.Root, native, brainRel, dstAbs string) (map[string]string, error) {
	hashes := map[string]string{}
	var totalBytes int64
	var walk func(sub string) error
	walk = func(sub string) error {
		f, err := root.Open(filepath.Join(brainRel, sub))
		if err != nil {
			return err
		}
		entries, err := f.ReadDir(-1)
		_ = f.Close()
		if err != nil {
			return err
		}
		for _, e := range entries {
			childSub := filepath.Join(sub, e.Name())
			childRel := filepath.Join(brainRel, childSub)
			if slashRel := "brain/" + native + "/" + filepath.ToSlash(childSub); !validTransferRel(native, slashRel) {
				return fmt.Errorf("agy: invalid brain path %q", slashRel)
			}
			fi, err := root.Lstat(childRel)
			if err != nil {
				return err
			}
			if fi.Mode()&os.ModeSymlink != 0 {
				return fmt.Errorf("agy: refusing to follow symlink %s", childRel)
			}
			if fi.IsDir() {
				if dstAbs != "" {
					if err := os.Mkdir(filepath.Join(dstAbs, childSub), 0o700); err != nil {
						return err
					}
				}
				if err := walk(childSub); err != nil {
					return err
				}
				continue
			}
			if !fi.Mode().IsRegular() {
				return fmt.Errorf("agy: refusing to read non-regular file %s", childRel)
			}
			if len(hashes) >= maxBrainFiles {
				return errors.New("agy: session brain directory exceeds file count limit")
			}
			if totalBytes += fi.Size(); totalBytes > maxBrainBytes {
				return errors.New("agy: session brain directory exceeds size limit")
			}
			var h string
			if dstAbs != "" {
				h, err = copyFileTo(root, childRel, filepath.Join(dstAbs, childSub), maxBrainBytes)
			} else {
				h, err = hashPath(root, childRel, maxBrainBytes, false)
			}
			if err != nil {
				return err
			}
			hashes[filepath.ToSlash(childSub)] = h
		}
		return nil
	}
	return hashes, walk("")
}

func openNoFollow(root *os.Root, path string) (*os.File, error) {
	if root != nil {
		return root.Open(path)
	}
	return os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
}

func copyFileTo(srcRoot *os.Root, srcPath, dstAbs string, maxBytes int64) (string, error) {
	in, err := openNoFollow(srcRoot, srcPath)
	if err != nil {
		return "", err
	}
	defer func() { _ = in.Close() }()
	out, err := os.OpenFile(dstAbs, os.O_CREATE|os.O_WRONLY|os.O_EXCL, 0o600)
	if err != nil {
		return "", err
	}
	h := sha256.New()
	var r io.Reader = in
	if maxBytes > 0 {
		r = io.LimitReader(in, maxBytes+1)
	}
	n, copyErr := io.Copy(io.MultiWriter(out, h), r)
	err = errors.Join(copyErr, out.Sync(), out.Close())
	if err != nil || (maxBytes > 0 && n > maxBytes) {
		_ = os.Remove(dstAbs)
		return "", cmp.Or(err, errors.New("agy: file exceeds size limit"))
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func hashPath(root *os.Root, path string, maxBytes int64, canonicalSQLite bool) (string, error) {
	f, err := openNoFollow(root, path)
	if err != nil {
		return "", err
	}
	defer func() { _ = f.Close() }()
	h := sha256.New()
	var r io.Reader = f
	if canonicalSQLite {
		// VACUUM INTO increments SQLite's 4-byte schema_cookie (bytes 40..43);
		// zero it so repeated canonical snapshots hash identically.
		var hdr [100]byte
		n, err := io.ReadFull(r, hdr[:])
		if err != nil && !errors.Is(err, io.ErrUnexpectedEOF) && !errors.Is(err, io.EOF) {
			return "", err
		}
		if n == 100 && string(hdr[:16]) == "SQLite format 3\x00" {
			clear(hdr[40:44])
		}
		_, _ = h.Write(hdr[:n])
	}
	if maxBytes > 0 {
		n, err := io.Copy(h, io.LimitReader(r, maxBytes+1))
		if err != nil {
			return "", err
		}
		if n > maxBytes {
			return "", errors.New("agy: file exceeds size limit")
		}
	} else if _, err := io.Copy(h, r); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func fsyncDir(path string) error {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return err
	}
	err = f.Sync()
	_ = f.Close()
	if errors.Is(err, syscall.EINVAL) || errors.Is(err, fs.ErrInvalid) {
		return nil
	}
	return err
}
