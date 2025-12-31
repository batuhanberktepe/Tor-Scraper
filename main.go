package main

import (
	"bufio"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/proxy"
)

const (
	TorProxyAddress = "127.0.0.1:9150"
	InputFile       = "targets.yaml"
	OutputDir       = "scan_results"
	LogFile         = "scan_report.log"
	UserAgent       = "Mozilla/5.0 (Windows NT 10.0; rv:102.0) Gecko/20100101 Firefox/102.0"
	RequestTimeout  = 90 * time.Second
)

var dualLogger *log.Logger

func main() {
	logFile, err := os.OpenFile(LogFile, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0666)
	if err != nil {
		log.Fatalf("Log dosyası açılamadı: %v", err)
	}
	defer logFile.Close()

	multiWriter := io.MultiWriter(os.Stdout, logFile)
	dualLogger = log.New(multiWriter, "", log.LstdFlags)

	dualLogger.Println("============== YENİ TARAMA BAŞLATILDI (CONCURRENT MOD) ==============")

	if err := os.MkdirAll(OutputDir, 0755); err != nil {
		dualLogger.Fatalf("[FATAL] Çıktı klasörü oluşturulamadı: %v", err)
	}

	httpClient, err := createTorHttpClient()
	if err != nil {
		dualLogger.Fatalf("[FATAL] Tor proxy yapılandırılamadı: %v", err)
	}

	dualLogger.Println("--- Tor Bağlantı Kontrolü ---")
	checkIP(httpClient)
	dualLogger.Println("-----------------------------")

	urls, err := readLines(InputFile)
	if err != nil {
		dualLogger.Printf("[ERR] %s dosyası okunamadı veya yok: %v", InputFile, err)
		return
	}

	dualLogger.Printf("[INFO] %d adet hedef URL yüklendi. Taramaya başlanıyor...\n", len(urls))

	var wg sync.WaitGroup

	for _, targetURL := range urls {
		if strings.TrimSpace(targetURL) == "" {
			continue
		}

		wg.Add(1)

		go func(url string) {
			defer wg.Done()
			scanURL(httpClient, url)
		}(targetURL)
	}

	wg.Wait()

	dualLogger.Println("====================================================")
	dualLogger.Println("[BİTTİ] Tüm tarama işlemleri tamamlandı.")
}

func createTorHttpClient() (*http.Client, error) {
	dialer, err := proxy.SOCKS5("tcp", TorProxyAddress, nil, proxy.Direct)
	if err != nil {
		return nil, err
	}

	transport := &http.Transport{
		Dial:                dialer.Dial,
		MaxIdleConns:        100,
		MaxIdleConnsPerHost: 10,
	}

	return &http.Client{
		Transport: transport,
		Timeout:   RequestTimeout,
	}, nil
}

func readLines(path string) ([]string, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()

	var lines []string
	scanner := bufio.NewScanner(file)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line != "" && !strings.HasPrefix(line, "#") {
			lines = append(lines, line)
		}
	}
	return lines, scanner.Err()
}

func scanURL(client *http.Client, urlStr string) {
	req, err := http.NewRequest("GET", urlStr, nil)
	if err != nil {
		dualLogger.Printf("[ERR] İstek oluşturma hatası: %s -> %v\n", urlStr, err)
		return
	}
	req.Header.Set("User-Agent", UserAgent)

	resp, err := client.Do(req)
	if err != nil {
		dualLogger.Printf("[FAIL] Scanning: %s -> TIMEOUT/ERROR\n", urlStr)
		return
	}
	defer resp.Body.Close()

	if resp.StatusCode == 200 {
		dualLogger.Printf("[INFO] Scanning: %s -> SUCCESS (200 OK)\n", urlStr)
		if err := saveResponse(urlStr, resp.Body); err != nil {
			dualLogger.Printf("[WARN] HTML kaydedilemedi: %s -> %v\n", urlStr, err)
		}
	} else {
		dualLogger.Printf("[FAIL] Scanning: %s -> STATUS %d\n", urlStr, resp.StatusCode)
	}
}

func saveResponse(urlStr string, body io.Reader) error {
	safeName := strings.ReplaceAll(urlStr, "http://", "")
	safeName = strings.ReplaceAll(safeName, "https://", "")
	safeName = strings.ReplaceAll(safeName, "/", "_")
	safeName = strings.ReplaceAll(safeName, ":", "")

	if len(safeName) > 100 {
		safeName = safeName[:100]
	}
	safeName = safeName + ".html"

	fullPath := filepath.Join(OutputDir, safeName)

	outFile, err := os.Create(fullPath)
	if err != nil {
		return err
	}
	defer outFile.Close()

	_, err = io.Copy(outFile, body)
	return err
}

func checkIP(client *http.Client) {
	resp, err := client.Get("http://check.torproject.org/api/ip")
	if err != nil {
		dualLogger.Printf("[UYARI] IP kontrolü başarısız: %v\n", err)
		return
	}
	defer resp.Body.Close()

	body, _ := io.ReadAll(resp.Body)
	cleanIP := strings.TrimSpace(string(body))
	dualLogger.Printf("Tor Check Yanıtı: %s", cleanIP)
}
