provider "genesyscloud" {
  oauthclient_id     = "client-id"
  oauthclient_secret = "client-secret"
  aws_region         = "us-east-1"

  gateway {
    host     = "gateway.example.com"
    port     = "443"
    protocol = "https"

    path_params {
      path_name  = "login"
      path_value = "genesys/login"
    }
    path_params {
      path_name  = "api"
      path_value = "genesys/api"
    }

    headers {
      name  = "X-Api-Key"
      value = var.gateway_api_key
    }

    mtls {
      cert_file = "certs/client.cert.pem"
      key_file  = "certs/client.key.pem"
      ca_file   = "certs/ca-chain.cert.pem"
    }
  }
}

variable "gateway_api_key" {
  type      = string
  sensitive = true
}
