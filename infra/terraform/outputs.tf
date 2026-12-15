output "public_ip" {
  description = "IP publique (créez l'enregistrement DNS A de var.domain_name vers cette adresse)"
  value       = aws_eip.secforge.public_ip
}

output "instance_id" {
  description = "Instance à administrer via : aws ssm start-session --target <id>"
  value       = aws_instance.secforge.id
}

output "url" {
  value = "https://${var.domain_name}"
}
