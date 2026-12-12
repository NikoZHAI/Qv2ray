package tun

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"syscall"
)

var PFAnchor = "org.qv2ray.tun"

const pfBinary = "/sbin/pfctl"

var pfToken = regexp.MustCompile(`(?m)^\s*Token[ \t]*:[ \t]*([0-9]+)[ \t]*$`)

type filterRecord struct {
	BootID             string
	Token              string
	AcquiringReference bool
	Rules              string
	StateAddresses     []netip.Addr
}

// PFGuard manages only a pre-attached child ruleset and its own PF enable
// reference. The root-level invocation must be the first filtering rule.
type PFGuard struct {
	path     string
	bootID   string
	record   *filterRecord
	verified bool
	run      pfRunner
}

type pfRunner func(context.Context, string, ...string) (string, string, error)

func (g *PFGuard) HasRecoveryRecord() bool { return g.record != nil }

func OpenPFGuard(journal *Journal) (*PFGuard, error) {
	if os.Geteuid() != 0 {
		return nil, errors.New("PF requires the privileged TUN service")
	}
	guard := &PFGuard{
		path: filepath.Join(journal.directory, "pf.json"), bootID: journal.bootID, run: runPF,
	}
	file, err := os.OpenFile(guard.path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if errors.Is(err, os.ErrNotExist) {
		return guard, nil
	}
	if err != nil {
		return nil, err
	}
	defer file.Close()
	info, err := file.Stat()
	const limit = 256 * 1024
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || !isPrivate(info) || info.Size() > limit {
		return nil, errors.New("unexpected PF control record owner, mode or size")
	}
	data, err := io.ReadAll(io.LimitReader(file, limit+1))
	if err != nil {
		return nil, err
	}
	var record filterRecord
	if len(data) > limit || decodeStrict(data, &record) != nil || record.BootID == "" {
		return nil, errors.New("invalid PF control record")
	}
	if record.Token != "" {
		if token, err := strconv.ParseUint(record.Token, 10, 64); err != nil || token == 0 {
			return nil, errors.New("invalid PF reference in the control record")
		}
	}
	if record.BootID == journal.bootID {
		guard.record = &record
	} else {
		// PF enable references belong to one boot. Never release a token
		// from an earlier boot or leave it blocking an idle AIO upgrade.
		if err := os.Remove(guard.path); err != nil {
			return nil, err
		}
		if err := syncDirectory(filepath.Dir(guard.path)); err != nil {
			return nil, err
		}
	}
	return guard, nil
}

type preparedFilter struct {
	rules     string
	canonical string
	active    string
}

func (g *PFGuard) prepare(ctx context.Context, config FilterConfig) (preparedFilter, error) {
	if err := g.CheckAttachment(ctx); err != nil {
		return preparedFilter{}, err
	}
	rules, err := FilterRules(config)
	if err != nil {
		return preparedFilter{}, err
	}
	parsed, _, err := g.run(ctx, rules, "-a", PFAnchor, "-o", "none", "-nvf", "-")
	if err != nil {
		return preparedFilter{}, err
	}
	canonical, err := canonicalFilterRules(parsed)
	if err != nil || canonical == "" || !strings.HasSuffix(canonical, "block drop quick all") {
		return preparedFilter{}, errors.New("PF did not return a usable canonical ruleset")
	}
	active, err := g.readAnchor(ctx)
	if err != nil {
		return preparedFilter{}, err
	}
	if g.record == nil && active != "" {
		return preparedFilter{}, errors.New("the TUN PF anchor already has rules without a matching ownership record")
	}
	return preparedFilter{rules: rules, canonical: canonical, active: active}, nil
}

func (g *PFGuard) Preflight(ctx context.Context, config FilterConfig) error {
	_, err := g.prepare(ctx, config)
	return err
}

func (g *PFGuard) Apply(ctx context.Context, config FilterConfig) error {
	prepared, err := g.prepare(ctx, config)
	if err != nil {
		return err
	}
	if g.record != nil && g.record.AcquiringReference {
		if err := g.recoverReference(); err != nil {
			return err
		}
	}
	if g.verified && g.record != nil && g.record.Rules == prepared.canonical && prepared.active == prepared.canonical {
		if err := g.Verify(ctx); err == nil {
			return nil
		}
	}
	g.verified = false
	addresses, err := hostStateAddresses(config)
	if err != nil {
		return err
	}
	record := filterRecord{BootID: g.bootID, Rules: prepared.canonical, StateAddresses: addresses}
	if g.record != nil {
		record.Token = g.record.Token
		record.StateAddresses = append(slices.Clone(addresses), g.record.StateAddresses...)
		slices.SortFunc(record.StateAddresses, netip.Addr.Compare)
		record.StateAddresses = slices.Compact(record.StateAddresses)
	}
	if err := g.save(record); err != nil {
		return err
	}
	if _, _, err := g.run(ctx, prepared.rules, "-a", PFAnchor, "-o", "none", "-f", "-"); err != nil {
		return err
	}
	hasReference, err := g.hasReference(ctx, record.Token)
	if err != nil {
		return err
	}
	if !hasReference {
		if err := g.acquireReference(ctx, record); err != nil {
			return err
		}
		record = *g.record
	}
	// PF states are checked before rules. Kill states to/from this host and
	// the service endpoints, preserving unrelated forwarded states where
	// possible. Remaining states prevent a verified transition.
	if err := g.clearHostStates(ctx, record.StateAddresses); err != nil {
		return err
	}
	if err := g.verifyActive(ctx); err != nil {
		return err
	}
	if !slices.Equal(record.StateAddresses, addresses) {
		record.StateAddresses = addresses
		if err := g.save(record); err != nil {
			return err
		}
	}
	g.verified = true
	return nil
}

func (g *PFGuard) Verify(ctx context.Context) error {
	if !g.verified {
		return errors.New("PF state cleanup and ruleset verification are incomplete")
	}
	err := g.verifyActive(ctx)
	if err != nil {
		g.verified = false
	}
	return err
}

func (g *PFGuard) verifyActive(ctx context.Context) error {
	if err := g.CheckAttachment(ctx); err != nil {
		return err
	}
	active, err := g.readAnchor(ctx)
	if err != nil {
		return err
	}
	if g.record == nil || active == "" || active != g.record.Rules {
		return errors.New("the active PF anchor differs from the expected rules")
	}
	present, err := g.hasReference(ctx, g.record.Token)
	if err != nil {
		return err
	}
	if !present {
		return errors.New("the TUN PF enable reference was lost")
	}
	info, _, err := g.run(ctx, "", "-s", "info")
	if err != nil {
		return err
	}
	if !strings.HasPrefix(strings.TrimSpace(info), "Status: Enabled") {
		return errors.New("the macOS packet filter is disabled")
	}
	return nil
}

func (g *PFGuard) Release(ctx context.Context) error {
	if g.record == nil {
		active, err := g.readAnchor(ctx)
		if err != nil {
			return err
		}
		if active != "" {
			return errors.New("the Qv2ray PF anchor has rules without a recovery record")
		}
		return nil
	}
	if _, _, err := g.run(ctx, "", "-a", PFAnchor, "-o", "none", "-f", "-"); err != nil {
		return err
	}
	g.verified = false
	active, err := g.readAnchor(ctx)
	if err != nil || active != "" {
		return errors.New("could not verify that the TUN PF anchor was removed")
	}
	if g.record.AcquiringReference {
		if err := g.recoverReference(); err != nil {
			return err
		}
	}
	present, err := g.hasReference(ctx, g.record.Token)
	if err != nil {
		return err
	}
	if present {
		if _, _, err := g.run(ctx, "", "-X", g.record.Token); err != nil {
			return err
		}
		present, err := g.hasReference(ctx, g.record.Token)
		if err != nil || present {
			return errors.New("could not verify release of the TUN PF reference")
		}
	}
	if err := os.Remove(g.path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err := syncDirectory(filepath.Dir(g.path)); err != nil {
		return err
	}
	g.record = nil
	return nil
}

func (g *PFGuard) referenceOutputPath() string {
	return filepath.Join(filepath.Dir(g.path), "pf-reference.log")
}

func (g *PFGuard) acquireReference(ctx context.Context, record filterRecord) error {
	// Redirect to a root-only file so a launchd restart can recover the token
	// if the helper exits after pfctl writes it but before it is journaled.
	file, err := os.OpenFile(g.referenceOutputPath(),
		os.O_WRONLY|os.O_CREATE|os.O_TRUNC|syscall.O_NOFOLLOW, 0600)
	if err != nil {
		return err
	}
	defer file.Close()
	record.Token = ""
	record.AcquiringReference = true
	if err := g.save(record); err != nil {
		return err
	}
	command := exec.CommandContext(ctx, pfBinary, "-E")
	command.Env = []string{"LC_ALL=C", "PATH=/usr/bin:/bin:/usr/sbin:/sbin"}
	command.Stdout, command.Stderr = file, file
	if err := command.Start(); err != nil {
		record.AcquiringReference = false
		return errors.Join(err, g.save(record))
	}
	err = command.Wait()
	if syncErr := file.Sync(); syncErr != nil {
		return errors.Join(err, syncErr)
	}
	return errors.Join(err, g.recoverReference())
}

func (g *PFGuard) recoverReference() error {
	file, err := os.OpenFile(g.referenceOutputPath(), os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return err
	}
	defer file.Close()
	info, err := file.Stat()
	const size = 4096
	if err != nil || !info.Mode().IsRegular() || !isPrivate(info) || info.Size() > size {
		return errors.New("unexpected PF reference output")
	}
	data, err := io.ReadAll(io.LimitReader(file, size+1))
	if err != nil {
		return err
	}
	match := pfToken.FindSubmatch(data)
	if len(data) > size || len(match) != 2 || string(match[1]) == "0" {
		return errors.New("PF did not record an enable token; inspect PF references from the local console")
	}
	record := *g.record
	record.Token, record.AcquiringReference = string(match[1]), false
	if err := g.save(record); err != nil {
		return err
	}
	// The durable record is authoritative. Deletion is only housekeeping.
	_ = os.Remove(g.referenceOutputPath())
	return nil
}

// Darwin pfctl -sr also prints normalization rules. Only these known
// non-filtering directives may precede the quick anchor; fail closed on
// every other preceding rule (including unknown future directives).
func firstFilterIsAnchor(rules, anchor string) bool {
	for _, line := range strings.Split(rules, "\n") {
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		switch fields[0] {
		case "scrub-anchor", "scrub":
			continue
		case "no":
			if len(fields) > 1 && fields[1] == "scrub" {
				continue
			}
		}
		name := `"` + anchor + `"`
		return (len(fields) == 3 || (len(fields) == 4 && fields[3] == "all")) &&
			fields[0] == "anchor" && fields[1] == name && fields[2] == "quick"
	}
	return false
}

func (g *PFGuard) CheckAttachment(ctx context.Context) error {
	rules, _, err := g.run(ctx, "", "-sr")
	if err != nil {
		return err
	}
	if !firstFilterIsAnchor(rules, PFAnchor) {
		return errors.New("the TUN PF anchor must be the first root filter rule")
	}
	interfaces, _, err := g.run(ctx, "", "-v", "-s", "Interfaces")
	if err != nil {
		return err
	}
	for _, line := range strings.Split(interfaces, "\n") {
		fields := strings.Fields(line)
		if len(fields) > 1 && strings.Contains(strings.ToLower(strings.Join(fields[1:], " ")), "skip") && fields[0] != "lo0" {
			return errors.New("PF skips a non-loopback interface")
		}
	}
	return nil
}

func hostStateAddresses(config FilterConfig) ([]netip.Addr, error) {
	interfaces, err := net.Interfaces()
	if err != nil {
		return nil, err
	}
	var addresses []netip.Addr
	for _, iface := range interfaces {
		prefixes, err := interfacePrefixes(&iface)
		if err != nil {
			return nil, err
		}
		for _, prefix := range prefixes {
			if ip := prefix.Addr(); ip.IsValid() && !ip.IsUnspecified() {
				addresses = append(addresses, ip)
			}
		}
	}
	for _, endpoint := range []*Endpoint{config.Node, config.Resolver} {
		if endpoint != nil {
			addresses = append(addresses, endpoint.Address.Addr())
		}
	}
	slices.SortFunc(addresses, netip.Addr.Compare)
	return slices.Compact(addresses), nil
}

func (g *PFGuard) clearHostStates(ctx context.Context, addresses []netip.Addr) error {
	for _, address := range addresses {
		anyAddress := "0.0.0.0/0"
		if address.Is6() {
			anyAddress = "::/0"
		}
		for _, args := range [][]string{{"-k", address.String()}, {"-k", anyAddress, "-k", address.String()}} {
			if _, _, err := g.run(ctx, "", args...); err != nil {
				return err
			}
		}
	}
	states, _, err := g.run(ctx, "", "-ss")
	if err != nil {
		return err
	}
	if strings.TrimSpace(states) != "" {
		return errors.New("PF still has existing states that could bypass the TUN filter")
	}
	return nil
}

func (g *PFGuard) readAnchor(ctx context.Context) (string, error) {
	output, _, err := g.run(ctx, "", "-a", PFAnchor, "-sr")
	if err != nil {
		return "", err
	}
	return canonicalFilterRules(output)
}

func canonicalFilterRules(output string) (string, error) {
	var rules []string
	for _, line := range strings.Split(output, "\n") {
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		if fields[0] != "pass" && fields[0] != "block" {
			return "", errors.New("unexpected rule in the TUN filter anchor")
		}
		rules = append(rules, strings.Join(fields, " "))
	}
	return strings.Join(rules, "\n"), nil
}

func (g *PFGuard) hasReference(ctx context.Context, token string) (bool, error) {
	if token == "" {
		return false, nil
	}
	output, _, err := g.run(ctx, "", "-s", "References")
	if err != nil {
		return false, err
	}
	for _, line := range strings.Split(output, "\n") {
		fields := strings.Fields(line)
		if len(fields) >= 3 && fields[1] == "pfctl" && fields[2] == token {
			return true, nil
		}
	}
	return false, nil
}

func (g *PFGuard) save(record filterRecord) error {
	g.record = &record
	return writeJournalValue(g.path, record)
}

func runPF(ctx context.Context, rules string, args ...string) (string, string, error) {
	command := exec.CommandContext(ctx, pfBinary, args...)
	command.Env = []string{"LC_ALL=C", "PATH=/usr/bin:/bin:/usr/sbin:/sbin"}
	var diagnostics strings.Builder
	command.Stdin = strings.NewReader(rules)
	command.Stderr = &diagnostics
	output, err := command.Output()
	if err != nil {
		err = fmt.Errorf("pfctl %s: %w: %s", strings.Join(args, " "), err, strings.TrimSpace(diagnostics.String()))
	}
	return string(output), diagnostics.String(), err
}
