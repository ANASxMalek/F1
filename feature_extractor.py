"""
Feature Extractor for Phishing Website Detection
Extracts various features from URLs to detect phishing attempts
"""

import re
import requests
from urllib.parse import urlparse, parse_qs
import tldextract
from bs4 import BeautifulSoup
import socket
import ssl
from datetime import datetime

class FeatureExtractor:
    """Extract features from URLs for phishing detection"""
    
    def __init__(self, url):
        self.url = url
        self.domain = ""
        self.path = ""
        self.parsed_url = None
        self.response = None
        self.soup = None
        
        # Parse URL
        try:
            if not url.startswith(('http://', 'https://')):
                self.url = 'http://' + url
            self.parsed_url = urlparse(self.url)
            self.domain = self.parsed_url.netloc
            self.path = self.parsed_url.path
        except:
            pass
    
    def extract_all_features(self):
        """Extract all features and return as a list"""
        features = []
        
        # URL-based features
        features.append(self.url_length())
        features.append(self.has_https())
        features.append(self.has_ip_address())
        features.append(self.has_at_symbol())
        features.append(self.has_double_slash())
        features.append(self.has_dash())
        features.append(self.subdomain_count())
        features.append(self.url_depth())
        features.append(self.has_suspicious_words())
        features.append(self.digit_count())
        features.append(self.letter_count())
        features.append(self.shortening_service())
        features.append(self.prefix_suffix())
        features.append(self.query_length())
        features.append(self.domain_length())
        
        # Additional features
        features.append(self.dot_count())
        features.append(self.special_char_count())
        features.append(self.has_port())
        features.append(self.tld_length())
        features.append(self.has_encoded_chars())
        
        return features
    
    def url_length(self):
        """Length of URL (longer URLs often indicate phishing)"""
        return len(self.url)
    
    def has_https(self):
        """Check if URL uses HTTPS (1 = yes, 0 = no)"""
        return 1 if self.url.startswith('https://') else 0
    
    def has_ip_address(self):
        """Check if domain is an IP address (phishing indicator)"""
        pattern = re.compile(r'(\d{1,3}\.){3}\d{1,3}')
        return 1 if pattern.search(self.domain) else 0
    
    def has_at_symbol(self):
        """Check for @ symbol in URL (phishing trick)"""
        return 1 if '@' in self.url else 0
    
    def has_double_slash(self):
        """Check for // after protocol (suspicious redirects)"""
        return 1 if self.url.count('//') > 1 else 0
    
    def has_dash(self):
        """Check for dash in domain (often used in phishing)"""
        return 1 if '-' in self.domain else 0
    
    def subdomain_count(self):
        """Count number of subdomains"""
        ext = tldextract.extract(self.url)
        return self.domain.count('.') - 1 if ext.suffix else self.domain.count('.')
    
    def url_depth(self):
        """Count depth of URL path (number of subdirectories)"""
        return len([x for x in self.path.split('/') if x])
    
    def has_suspicious_words(self):
        """Check for common phishing keywords"""
        suspicious_words = [
            'login', 'signin', 'account', 'update', 'verify', 'secure',
            'banking', 'confirm', 'password', 'suspended', 'locked',
            'paypal', 'ebay', 'amazon', 'credential', 'security'
        ]
        url_lower = self.url.lower()
        return 1 if any(word in url_lower for word in suspicious_words) else 0
    
    def digit_count(self):
        """Count digits in URL"""
        return sum(c.isdigit() for c in self.url)
    
    def letter_count(self):
        """Count letters in URL"""
        return sum(c.isalpha() for c in self.url)
    
    def shortening_service(self):
        """Check if URL uses a shortening service"""
        shorteners = ['bit.ly', 'goo.gl', 'tinyurl', 't.co', 'ow.ly', 'is.gd']
        return 1 if any(short in self.domain for short in shorteners) else 0
    
    def prefix_suffix(self):
        """Check for dash in domain (prefix-suffix separation)"""
        return 1 if '-' in self.domain else 0
    
    def query_length(self):
        """Length of query parameters"""
        query = self.parsed_url.query if self.parsed_url else ''
        return len(query)
    
    def domain_length(self):
        """Length of domain name"""
        return len(self.domain)
    
    def dot_count(self):
        """Count dots in URL"""
        return self.url.count('.')
    
    def special_char_count(self):
        """Count special characters in URL"""
        special_chars = ['!', '#', '$', '%', '&', '*', '+', ',', ':', ';', '=', '?', '@', '[', ']', '^', '_', '`', '{', '}', '|', '~']
        return sum(self.url.count(char) for char in special_chars)
    
    def has_port(self):
        """Check if URL has explicit port number"""
        return 1 if self.parsed_url and self.parsed_url.port else 0
    
    def tld_length(self):
        """Length of top-level domain"""
        ext = tldextract.extract(self.url)
        return len(ext.suffix) if ext.suffix else 0
    
    def has_encoded_chars(self):
        """Check for URL encoded characters (like %20)"""
        return 1 if '%' in self.url else 0


def extract_features_from_url(url):
    """
    Main function to extract features from a URL
    Returns a list of 20 features
    """
    extractor = FeatureExtractor(url)
    return extractor.extract_all_features()


# Feature names for reference
FEATURE_NAMES = [
    'url_length', 'has_https', 'has_ip_address', 'has_at_symbol',
    'has_double_slash', 'has_dash', 'subdomain_count', 'url_depth',
    'has_suspicious_words', 'digit_count', 'letter_count', 'shortening_service',
    'prefix_suffix', 'query_length', 'domain_length', 'dot_count',
    'special_char_count', 'has_port', 'tld_length', 'has_encoded_chars'
]
