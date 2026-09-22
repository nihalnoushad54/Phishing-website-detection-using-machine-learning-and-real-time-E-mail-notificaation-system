import ipaddress
import re
import socket
import requests

from bs4 import BeautifulSoup
from urllib.parse import urlparse
from datetime import date


class FeatureExtraction:

    def __init__(self, url):

        self.url = url
        self.features = []

        self.domain = ""
        self.urlparse = None
        self.response = None
        self.soup = BeautifulSoup("", "html.parser")
        self.whois_response = None

        # -------------------------------------------------
        # Parse URL
        # -------------------------------------------------

        try:
            self.urlparse = urlparse(self.url)
            self.domain = self.urlparse.netloc
        except Exception:
            self.urlparse = None
            self.domain = ""

        # -------------------------------------------------
        # Remove port from domain
        # -------------------------------------------------

        try:
            self.domain = self.domain.split(":")[0]
        except Exception:
            pass

        # -------------------------------------------------
        # Download webpage
        # -------------------------------------------------

        try:

            headers = {
                "User-Agent":
                "Mozilla/5.0 "
                "(Windows NT 10.0; Win64; x64) "
                "AppleWebKit/537.36 "
                "(KHTML, like Gecko) "
                "Chrome/120.0 Safari/537.36"
            }

            self.response = requests.get(
                self.url,
                headers=headers,
                timeout=8,
                allow_redirects=True
            )

            self.soup = BeautifulSoup(
                self.response.text,
                "html.parser"
            )

        except Exception:

            self.response = None
            self.soup = BeautifulSoup(
                "",
                "html.parser"
            )

        # -------------------------------------------------
        # WHOIS
        # -------------------------------------------------

        try:

            import whois

            self.whois_response = whois.whois(
                self.domain
            )

        except Exception:

            self.whois_response = None

        # -------------------------------------------------
        # Generate 30 features
        # -------------------------------------------------

        self.features.append(self.UsingIp())             # 1
        self.features.append(self.longUrl())             # 2
        self.features.append(self.shortUrl())            # 3
        self.features.append(self.symbol())              # 4
        self.features.append(self.redirecting())         # 5
        self.features.append(self.prefixSuffix())        # 6
        self.features.append(self.SubDomains())          # 7
        self.features.append(self.Hppts())               # 8
        self.features.append(self.DomainRegLen())        # 9
        self.features.append(self.Favicon())             # 10

        self.features.append(self.NonStdPort())          # 11
        self.features.append(self.HTTPSDomainURL())      # 12
        self.features.append(self.RequestURL())          # 13
        self.features.append(self.AnchorURL())           # 14
        self.features.append(self.LinksInScriptTags())   # 15
        self.features.append(self.ServerFormHandler())  # 16
        self.features.append(self.InfoEmail())           # 17
        self.features.append(self.AbnormalURL())         # 18
        self.features.append(self.WebsiteForwarding())   # 19
        self.features.append(self.StatusBarCust())       # 20

        self.features.append(self.DisableRightClick())   # 21
        self.features.append(self.UsingPopupWindow())    # 22
        self.features.append(self.IframeRedirection())   # 23
        self.features.append(self.AgeofDomain())         # 24
        self.features.append(self.DNSRecording())        # 25
        self.features.append(self.WebsiteTraffic())      # 26
        self.features.append(self.PageRank())            # 27
        self.features.append(self.GoogleIndex())         # 28
        self.features.append(self.LinksPointingToPage()) # 29
        self.features.append(self.StatsReport())         # 30


    # =====================================================
    # 1. USING IP
    # =====================================================

    def UsingIp(self):

        try:

            hostname = self.urlparse.hostname

            ipaddress.ip_address(hostname)

            return -1

        except Exception:

            return 1


    # =====================================================
    # 2. LONG URL
    # =====================================================

    def longUrl(self):

        length = len(self.url)

        if length < 54:
            return 1

        elif length <= 75:
            return 0

        else:
            return -1


    # =====================================================
    # 3. SHORT URL
    # =====================================================

    def shortUrl(self):

        pattern = (
            r"bit\.ly|goo\.gl|shorte\.st|go2l\.ink|"
            r"x\.co|ow\.ly|t\.co|tinyurl|tr\.im|is\.gd|"
            r"cli\.gs|tiny\.cc|url4\.eu|twit\.ac|"
            r"su\.pr|twurl\.nl|snipurl\.com|short\.to|"
            r"bit\.do|lnkd\.in|adf\.ly|bitly\.com|"
            r"cur\.lv|po\.st|bc\.vc|u\.to|j\.mp|"
            r"cutt\.us|v\.gd|1url\.com"
        )

        if re.search(
            pattern,
            self.url,
            re.IGNORECASE
        ):

            return -1

        return 1


    # =====================================================
    # 4. @ SYMBOL
    # =====================================================

    def symbol(self):

        if "@" in self.url:
            return -1

        return 1


    # =====================================================
    # 5. REDIRECTING //
    # =====================================================

    def redirecting(self):

        if self.url.rfind("//") > 6:
            return -1

        return 1


    # =====================================================
    # 6. PREFIX SUFFIX
    # =====================================================

    def prefixSuffix(self):

        try:

            if "-" in self.domain:
                return -1

            return 1

        except Exception:

            return 1


    # =====================================================
    # 7. SUBDOMAINS
    # =====================================================

    def SubDomains(self):

        try:

            hostname = self.urlparse.hostname or ""

            dot_count = hostname.count(".")

            if dot_count == 1:
                return 1

            elif dot_count == 2:
                return 0

            else:
                return -1

        except Exception:

            return 1


    # =====================================================
    # 8. HTTPS
    # =====================================================

    def Hppts(self):

        try:

            if self.urlparse.scheme.lower() == "https":
                return 1

            return -1

        except Exception:

            return -1


    # =====================================================
    # 9. DOMAIN REGISTRATION LENGTH
    # =====================================================

    def DomainRegLen(self):

        try:

            if not self.whois_response:
                return 0

            expiration_date = (
                self.whois_response.expiration_date
            )

            creation_date = (
                self.whois_response.creation_date
            )

            if isinstance(
                expiration_date,
                list
            ):
                expiration_date = (
                    expiration_date[0]
                )

            if isinstance(
                creation_date,
                list
            ):
                creation_date = (
                    creation_date[0]
                )

            if not expiration_date or not creation_date:
                return 0

            age = (
                (expiration_date.year -
                 creation_date.year) * 12
                +
                (expiration_date.month -
                 creation_date.month)
            )

            if age >= 12:
                return 1

            return -1

        except Exception:

            # Unknown = neutral
            return 0


    # =====================================================
    # 10. FAVICON
    # =====================================================

    def Favicon(self):

        try:

            links = self.soup.find_all(
                "link",
                href=True
            )

            if not links:
                return 0

            for link in links:

                href = link.get("href", "")

                if (
                    "icon" in link.get(
                        "rel",
                        []
                    )
                    or
                    "favicon" in href.lower()
                ):

                    if (
                        self.domain in href
                        or href.startswith("/")
                        or href.startswith(
                            self.url
                        )
                    ):

                        return 1

            return 0

        except Exception:

            return 0


    # =====================================================
    # 11. NON STANDARD PORT
    # =====================================================

    def NonStdPort(self):

        try:

            port = self.urlparse.port

            if port is None:
                return 1

            if port in [80, 443]:
                return 1

            return -1

        except Exception:

            return 1


    # =====================================================
    # 12. HTTPS DOMAIN URL
    # =====================================================

    def HTTPSDomainURL(self):

        try:

            if "https" in self.domain.lower():
                return -1

            return 1

        except Exception:

            return 1


    # =====================================================
    # 13. REQUEST URL
    # =====================================================

    def RequestURL(self):

        try:

            total = 0
            external = 0

            tags = []

            tags.extend(
                self.soup.find_all(
                    "img",
                    src=True
                )
            )

            tags.extend(
                self.soup.find_all(
                    "audio",
                    src=True
                )
            )

            tags.extend(
                self.soup.find_all(
                    "embed",
                    src=True
                )
            )

            tags.extend(
                self.soup.find_all(
                    "iframe",
                    src=True
                )
            )

            for tag in tags:

                src = tag.get(
                    "src",
                    ""
                )

                if not src:
                    continue

                total += 1

                if (
                    self.domain not in src
                    and not src.startswith("/")
                    and not src.startswith("#")
                ):

                    external += 1

            if total == 0:
                return 1

            percentage = (
                external / total
            ) * 100

            if percentage < 22:
                return 1

            elif percentage < 61:
                return 0

            return -1

        except Exception:

            return 0


    # =====================================================
    # 14. ANCHOR URL
    # =====================================================

    def AnchorURL(self):

        try:

            anchors = self.soup.find_all(
                "a",
                href=True
            )

            if not anchors:
                return 1

            unsafe = 0

            for a in anchors:

                href = a.get(
                    "href",
                    ""
                )

                if (
                    "#" in href
                    or "javascript:" in href.lower()
                    or "mailto:" in href.lower()
                ):

                    unsafe += 1

                    continue

                parsed = urlparse(
                    href
                )

                if (
                    parsed.netloc
                    and self.domain
                    not in parsed.netloc
                ):

                    unsafe += 1

            percentage = (
                unsafe /
                len(anchors)
            ) * 100

            if percentage < 31:
                return 1

            elif percentage < 67:
                return 0

            return -1

        except Exception:

            return 0


    # =====================================================
    # 15. LINKS IN SCRIPT TAGS
    # =====================================================

    def LinksInScriptTags(self):

        try:

            total = 0
            external = 0

            tags = []

            tags.extend(
                self.soup.find_all(
                    "link",
                    href=True
                )
            )

            tags.extend(
                self.soup.find_all(
                    "script",
                    src=True
                )
            )

            for tag in tags:

                href = (
                    tag.get("href")
                    or tag.get("src")
                    or ""
                )

                if not href:
                    continue

                total += 1

                parsed = urlparse(
                    href
                )

                if (
                    parsed.netloc
                    and self.domain
                    not in parsed.netloc
                ):

                    external += 1

            if total == 0:
                return 1

            percentage = (
                external /
                total
            ) * 100

            if percentage < 17:
                return 1

            elif percentage < 81:
                return 0

            return -1

        except Exception:

            return 0


    # =====================================================
    # 16. SERVER FORM HANDLER
    # =====================================================

    def ServerFormHandler(self):

        try:

            forms = self.soup.find_all(
                "form",
                action=True
            )

            if not forms:
                return 1

            for form in forms:

                action = form.get(
                    "action",
                    ""
                )

                if (
                    action == ""
                    or action.lower()
                    == "about:blank"
                ):

                    return -1

                parsed = urlparse(
                    action
                )

                if (
                    parsed.netloc
                    and self.domain
                    not in parsed.netloc
                ):

                    return 0

            return 1

        except Exception:

            return 0


    # =====================================================
    # 17. INFO EMAIL
    # =====================================================

    def InfoEmail(self):

        try:

            page = self.response.text if self.response else ""

            if re.search(
                r"mailto:|mail\(",
                page,
                re.IGNORECASE
            ):

                return -1

            return 1

        except Exception:

            return 0


    # =====================================================
    # 18. ABNORMAL URL
    # =====================================================

    def AbnormalURL(self):

        try:

            if not self.response:
                return 0

            if self.response.status_code >= 400:
                return -1

            return 1

        except Exception:

            return 0


    # =====================================================
    # 19. WEBSITE FORWARDING
    # =====================================================

    def WebsiteForwarding(self):

        try:

            if not self.response:
                return 0

            history_length = len(
                self.response.history
            )

            if history_length <= 1:
                return 1

            elif history_length <= 4:
                return 0

            return -1

        except Exception:

            return 0


    # =====================================================
    # 20. STATUS BAR CUSTOMIZATION
    # =====================================================

    def StatusBarCust(self):

        try:

            page = self.response.text if self.response else ""

            if re.search(
                r"onmouseover",
                page,
                re.IGNORECASE
            ):

                return -1

            return 1

        except Exception:

            return 0


    # =====================================================
    # 21. DISABLE RIGHT CLICK
    # =====================================================

    def DisableRightClick(self):

        try:

            page = self.response.text if self.response else ""

            if re.search(
                r"event\.button\s*==\s*2",
                page,
                re.IGNORECASE
            ):

                return -1

            return 1

        except Exception:

            return 0


    # =====================================================
    # 22. POPUP WINDOW
    # =====================================================

    def UsingPopupWindow(self):

        try:

            page = self.response.text if self.response else ""

            if re.search(
                r"alert\s*\(",
                page,
                re.IGNORECASE
            ):

                return -1

            return 1

        except Exception:

            return 0


    # =====================================================
    # 23. IFRAME REDIRECTION
    # =====================================================

    def IframeRedirection(self):

        try:

            if self.soup.find(
                "iframe"
            ):

                return -1

            return 1

        except Exception:

            return 0


    # =====================================================
    # 24. AGE OF DOMAIN
    # =====================================================

    def AgeofDomain(self):

        try:

            if not self.whois_response:
                return 0

            creation_date = (
                self.whois_response.creation_date
            )

            if isinstance(
                creation_date,
                list
            ):

                creation_date = (
                    creation_date[0]
                )

            if not creation_date:
                return 0

            today = date.today()

            age = (
                (today.year -
                 creation_date.year) * 12
                +
                (today.month -
                 creation_date.month)
            )

            if age >= 6:
                return 1

            return -1

        except Exception:

            return 0


    # =====================================================
    # 25. DNS RECORDING
    # =====================================================

    def DNSRecording(self):

        try:

            if not self.whois_response:
                return 0

            creation_date = (
                self.whois_response.creation_date
            )

            if isinstance(
                creation_date,
                list
            ):

                creation_date = (
                    creation_date[0]
                )

            if not creation_date:
                return 0

            today = date.today()

            age = (
                (today.year -
                 creation_date.year) * 12
                +
                (today.month -
                 creation_date.month)
            )

            if age >= 6:
                return 1

            return -1

        except Exception:

            return 0


    # =====================================================
    # 26. WEBSITE TRAFFIC
    # =====================================================

    def WebsiteTraffic(self):

        # Alexa service used by the original project
        # is no longer reliable.
        #
        # Return neutral value instead of automatically
        # marking the URL as phishing.

        return 0


    # =====================================================
    # 27. PAGERANK
    # =====================================================

    def PageRank(self):

        # External PageRank service is unreliable.
        #
        # Don't turn service failure into phishing.

        return 0


    # =====================================================
    # 28. GOOGLE INDEX
    # =====================================================

    def GoogleIndex(self):

        # Avoid scraping Google during every prediction.
        #
        # Unknown = neutral.

        return 0


    # =====================================================
    # 29. LINKS POINTING TO PAGE
    # =====================================================

    def LinksPointingToPage(self):

        try:

            if not self.response:
                return 0

            number_of_links = len(
                self.soup.find_all(
                    "a",
                    href=True
                )
            )

            if number_of_links == 0:
                return 1

            elif number_of_links <= 2:
                return 0

            return -1

        except Exception:

            return 0


    # =====================================================
    # 30. STATS REPORT
    # =====================================================

    def StatsReport(self):

        try:

            suspicious_domains = [
                "at.ua",
                "usa.cc",
                "baltazarpresentes.com.br",
                "pe.hu",
                "esy.es",
                "hol.es",
                "sweddy.com",
                "myjino.ru",
                "96.lt",
                "ow.ly"
            ]

            for suspicious in suspicious_domains:

                if suspicious in self.url.lower():

                    return -1

            try:

                ip_address = socket.gethostbyname(
                    self.domain
                )

            except Exception:

                return 0

            suspicious_ips = [
                "146.112.61.108",
                "213.174.157.151",
                "121.50.168.88",
                "192.185.217.116",
                "78.46.211.158",
                "181.174.165.13",
                "46.242.145.103",
                "121.50.168.40",
                "83.125.22.219",
                "46.242.145.98",
                "107.151.148.44",
                "107.151.148.107",
                "64.70.19.203",
                "199.184.144.27",
                "107.151.148.108",
                "107.151.148.109",
                "119.28.52.61",
                "54.83.43.69",
                "52.69.166.231",
                "216.58.192.225"
            ]

            if ip_address in suspicious_ips:
                return -1

            return 1

        except Exception:

            return 0


    # =====================================================
    # RETURN FEATURES
    # =====================================================

    def getFeaturesList(self):

        return self.features