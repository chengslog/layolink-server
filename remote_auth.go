package main

import (
	"bytes"
	"crypto/subtle"
	"io"
	"net"
	"net/http"
	"slices"
	"strings"
	"time"

	fido "github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"
)

const (
	remoteCookie    = "__Host-layolink-remote"
	challengeCookie = "__Host-layolink-challenge"
)

func managementCookie(name string) bool {
	return strings.EqualFold(name, cookieName) || strings.EqualFold(name, remoteCookie) || strings.EqualFold(name, challengeCookie)
}

func (a *remoteAccount) WebAuthnID() []byte          { return []byte(a.Handle) }
func (a *remoteAccount) WebAuthnName() string        { return "administrator" }
func (a *remoteAccount) WebAuthnDisplayName() string { return "叠应同步管理员" }
func (a *remoteAccount) WebAuthnCredentials() []webauthn.Credential {
	keys := make([]webauthn.Credential, len(a.Keys))
	for i, k := range a.Keys {
		keys[i] = k.Credential
	}
	return keys
}
func (a *remoteAccount) origin() string { return "https://" + net.JoinHostPort(a.Domain, a.Port) }
func (a *remoteAccount) relyingParty() *webauthn.WebAuthn {
	timeout := webauthn.TimeoutConfig{Enforce: true, Timeout: remoteChallengeLife, TimeoutUVD: remoteChallengeLife}
	rp, err := webauthn.New(&webauthn.Config{
		RPID: a.Domain, RPDisplayName: "叠应同步", RPOrigins: []string{a.origin()},
		AuthenticatorSelection: fido.AuthenticatorSelection{UserVerification: fido.VerificationRequired, ResidentKey: fido.ResidentKeyRequirementPreferred},
		Timeouts:               webauthn.TimeoutsConfig{Login: timeout, Registration: timeout},
	})
	must(err)
	return rp
}

func remoteBrowser(r *http.Request) string {
	ua := r.UserAgent()
	browser := "浏览器"
	switch {
	case strings.Contains(ua, "Edg/"):
		browser = "Edge"
	case strings.Contains(ua, "Firefox/") || strings.Contains(ua, "FxiOS/"):
		browser = "Firefox"
	case strings.Contains(ua, "Chrome/") || strings.Contains(ua, "CriOS/"):
		browser = "Chrome"
	case strings.Contains(ua, "Safari/"):
		browser = "Safari"
	}
	for _, os := range []string{"iPhone", "iPad", "Android", "Windows", "Macintosh", "Linux"} {
		if strings.Contains(ua, os) {
			return browser + " · " + os
		}
	}
	return browser
}

func setRemoteCookie(w http.ResponseWriter, name, value string, lifetime time.Duration) {
	http.SetCookie(w, &http.Cookie{Name: name, Value: value, Path: "/", MaxAge: int(lifetime / time.Second), Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode})
}

func remoteToken(r *http.Request, name string) string {
	if list := r.CookiesNamed(name); len(list) == 1 && len(list[0].Value) == 64 {
		return hash(list[0].Value)
	}
	return ""
}

// Charge starts, including incomplete assertions, before expensive work. The
// two budgets and the Argon2 worker slots are independent of LAN recovery.
func (m *remoteState) allowStart(ip string, now time.Time) {
	for k, attempts := range m.attempts {
		for len(attempts) > 0 && now.Sub(attempts[0]) >= 5*time.Minute {
			attempts = attempts[1:]
		}
		if len(attempts) == 0 {
			delete(m.attempts, k)
		} else {
			m.attempts[k] = attempts
		}
	}
	check(len(m.attempts[ip]) < 6 && len(m.attempts["all"]) < 40, 429, "slow_down")
	for _, k := range []string{ip, "all"} {
		m.attempts[k] = append(m.attempts[k], now)
	}
}

func (c *console) checkRemote(s *serviceInstance) {
	a := c.user.Remote
	check(a != nil && c.services.current(s) && s.usable() && s.cert.active.Load().valid() && a.Domain == s.spec.Domain && a.Port == c.services.publicPort, 403, "remote_disabled")
}

// The caller holds console.mu. Do not block local recovery or revocation
// while deriving the password. Recheck the active route and authorization
// generation before issuing a challenge even if the password matched.
func (c *console) remotePassword(s *serviceInstance, password string) bool {
	m := c.remote
	select {
	case m.workers <- struct{}{}:
		defer func() { <-m.workers }()
	default:
		check(false, 429, "slow_down")
	}
	salt, digest, generation := c.user.Salt, c.user.Password, m.generation
	ok := func() bool {
		c.mu.Unlock()
		defer c.mu.Lock()
		return len(password) <= 256 && len(digest) == 32 && subtle.ConstantTimeCompare(derive(password, []byte(salt)), digest) == 1
	}()
	c.checkRemote(s)
	check(generation == m.generation && salt == c.user.Salt, 403, "remote_stale")
	return ok
}

func (c *console) beginRemote(w http.ResponseWriter, r *http.Request, s *serviceInstance, pairing bool, b M) M {
	m, ip := c.remote, source(r)
	delete(m.challenges, remoteToken(r, challengeCookie))
	delete(m.sessions, remoteToken(r, remoteCookie))
	m.allowStart(ip, time.Now())
	ch := remoteChallenge{ip: ip, agent: hash(r.UserAgent())}
	var options any
	var err error
	if pairing {
		a, p := c.user.Remote, m.pair
		code := strings.ToUpper(strings.TrimSpace(str(b["code"])))
		if p == nil || p.pending != nil || !same(p.codeHash, hash(code)) {
			c.saveRemote(c.user, r, "pairFailed", "")
			check(false, 401, "remote_pair")
		}
		// A single code authorizes one creation ceremony, never a login.
		p.codeHash = ""
		ch.pairID = p.id
		exclude := webauthn.Credentials(a.WebAuthnCredentials()).CredentialDescriptors()
		options, ch.session, err = a.relyingParty().BeginRegistration(a, webauthn.WithExclusions(exclude), webauthn.WithRegistrationOrigin(a.origin()))
	} else {
		if !c.remotePassword(s, str(b["password"])) || len(c.user.Remote.Keys) == 0 {
			c.saveRemote(c.user, r, "loginFailed", "")
			check(false, 401, "remote_login")
		}
		a := c.user.Remote
		options, ch.session, err = a.relyingParty().BeginLogin(a, webauthn.WithUserVerification(fido.VerificationRequired), webauthn.WithLoginOrigin(a.origin()))
	}
	must(err)
	ch.until = time.Now().Add(remoteChallengeLife)
	token := secret(32)
	m.challenges[hash(token)] = ch
	setRemoteCookie(w, challengeCookie, token, remoteChallengeLife)
	return M{"options": options}
}

func (c *console) finishRemote(w http.ResponseWriter, r *http.Request, pairing bool, raw []byte) M {
	m, a := c.remote, c.user.Remote
	delete(m.sessions, remoteToken(r, remoteCookie))
	token := remoteToken(r, challengeCookie)
	ch, ok := m.challenges[token]
	delete(m.challenges, token)
	setRemoteCookie(w, challengeCookie, "", -time.Second)
	check(ok && same(ch.ip, source(r)) && same(ch.agent, hash(r.UserAgent())) && pairing == (ch.pairID != "") && time.Now().Before(ch.until), 401, "remote_challenge")
	r.Body = io.NopCloser(bytes.NewReader(raw))
	rp := a.relyingParty()
	if pairing {
		p := m.pair
		check(p != nil && p.pending == nil && same(ch.pairID, p.id) && time.Now().Before(p.until), 401, "remote_pair")
		key, err := rp.FinishRegistration(a, *ch.session, r)
		if err != nil || !verifiedPasskey(key) || slices.ContainsFunc(a.Keys, func(k remoteKey) bool { return bytes.Equal(k.Credential.ID, key.ID) }) {
			m.cancelPair()
			c.saveRemote(c.user, r, "pairFailed", "")
			check(false, 401, "remote_key")
		}
		code := strings.ToUpper(secret(4))
		p.pending = &remoteKey{ID: secret(16), Name: p.name, Created: time.Now().UTC(), Credential: *key}
		p.confirmation, p.ip, p.browser = hash(code), source(r), remoteBrowser(r)
		// Only the registering browser sees this value. The initiating LAN
		// session must independently type it before the key is trusted.
		return M{"confirmation": code, "expires": p.until, "name": p.name}
	}

	key, err := rp.FinishLogin(a, *ch.session, r)
	if err != nil || !verifiedPasskey(key) {
		c.saveRemote(c.user, r, "loginFailed", "")
		check(false, 401, "remote_key")
	}
	i := slices.IndexFunc(a.Keys, func(k remoteKey) bool { return bytes.Equal(k.Credential.ID, key.ID) })
	check(i >= 0, 401, "remote_key")
	k := a.Keys[i]
	if key.Authenticator.CloneWarning {
		m.endKey(k.ID)
		c.saveRemote(c.user, r, "counterFailed", k.Name)
		check(false, 401, "remote_key")
	}
	u, next := c.user, *a
	next.Keys = slices.Clone(a.Keys)
	next.Keys[i].Credential = *key
	u.Remote = &next
	c.saveRemote(u, r, "login", k.Name)
	delete(m.attempts, source(r))
	if len(m.sessions) >= remoteDevices {
		var oldest string
		for id, v := range m.sessions {
			if oldest == "" || v.started.Before(m.sessions[oldest].started) {
				oldest = id
			}
		}
		delete(m.sessions, oldest)
	}
	now, session := time.Now().UTC(), secret(32)
	l := remoteSession{id: secret(16), keyID: k.ID, name: k.Name, csrf: secret(32), ip: source(r), browser: remoteBrowser(r), agent: hash(r.UserAgent()), started: now, idle: now.Add(remoteIdle), expires: now.Add(remoteLife)}
	m.sessions[hash(session)] = l
	setRemoteCookie(w, remoteCookie, session, remoteLife)
	return M{"csrf": l.csrf}
}

func verifiedPasskey(k *webauthn.Credential) bool {
	return k != nil && k.Flags.UserPresent && k.Flags.UserVerified && len(k.ID) > 0 && len(k.PublicKey) > 0
}

func (c *console) remoteSession(r *http.Request) (string, remoteSession) {
	key := remoteToken(r, remoteCookie)
	v, ok := c.remote.sessions[key]
	if !ok || !same(v.ip, source(r)) || !same(v.agent, hash(r.UserAgent())) || c.user.Remote == nil ||
		!slices.ContainsFunc(c.user.Remote.Keys, func(k remoteKey) bool { return same(k.ID, v.keyID) }) {
		delete(c.remote.sessions, key)
		return "", remoteSession{}
	}
	return key, v
}
