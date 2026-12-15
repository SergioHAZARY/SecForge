variable "region" {
  description = "Région AWS"
  type        = string
  default     = "eu-west-3"
}

variable "availability_zone" {
  description = "Zone de disponibilité explicite (épinglée)"
  type        = string
  default     = "eu-west-3a"
}

variable "name" {
  description = "Préfixe des ressources"
  type        = string
  default     = "secforge"
}

variable "instance_type" {
  description = "Type d'instance (les scanners sont gourmands : 4 vCPU / 16 Go conseillés)"
  type        = string
  default     = "t3.xlarge"
}

variable "root_volume_gb" {
  description = "Taille du disque système chiffré (images des scanners + bases CVE)"
  type        = number
  default     = 80
}

variable "allowed_https_cidrs" {
  description = "CIDR autorisés à joindre l'interface HTTPS (restreignez à votre réseau)"
  type        = list(string)
}

variable "domain_name" {
  description = "Nom DNS public de SecForge (certificat Let's Encrypt via Caddy)"
  type        = string
}

variable "acme_email" {
  description = "E-mail de contact Let's Encrypt"
  type        = string
}

variable "git_repository" {
  description = "Dépôt Git de SecForge à déployer"
  type        = string
  default     = "https://github.com/SergioHAZARY/SecForge.git"
}

variable "vpc_cidr" {
  description = "CIDR du VPC dédié"
  type        = string
  default     = "10.42.0.0/16"
}
