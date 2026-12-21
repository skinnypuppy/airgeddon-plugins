#!/usr/bin/env bash

#Global shellcheck disabled warnings
#shellcheck disable=SC2034,SC2154

###### GENERIC PLUGIN VARS ######

plugin_name="HTTPS Captive Portal"
plugin_description="Serves the ET captive portal over HTTPS with a publicly-trusted certificate (zero browser warnings) redirecting HTTP captive portal probes to your own domain"
plugin_author="skinnypuppy"

#Enabled 1 / Disabled 0 - Set this plugin as enabled - Default value 1
plugin_enabled=1

###### PLUGIN REQUIREMENTS ######

#Set airgeddon versions to apply this plugin (leave blank to set no limits, minimum version recommended is 10.0 on which plugins feature was added)
plugin_minimum_ag_affected_version="10.0"
plugin_maximum_ag_affected_version=""

#Set only one element in the array "*" to affect all distros, otherwise add them one by one with the name which airgeddon uses for that distro (examples "BlackArch", "Parrot", "Kali")
plugin_distros_supported=("*")

###### CONFIGURATION VARS ######

#Your real domain holding the publicly-trusted certificate (e.g. portal.yourdomain.com). Leave empty to keep the portal on plain HTTP (stock behavior)
AG_HTTPS_PORTAL_DOMAIN="${AG_HTTPS_PORTAL_DOMAIN:-}"

#fullchain.pem and privkey.pem for the portal domain (Let's Encrypt via DNS-01 works without any open ports on the attack box)
#Defaults point to the certs directory shipped next to this plugin file
AG_HTTPS_PORTAL_CERT="${AG_HTTPS_PORTAL_CERT:-$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" &> /dev/null && pwd)/certs/portal-fullchain.pem}"
AG_HTTPS_PORTAL_KEY="${AG_HTTPS_PORTAL_KEY:-$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" &> /dev/null && pwd)/certs/portal-privkey.pem}"

###### CUSTOM FUNCTIONS ######

#Just create here new custom functions if they are needed
#They can be called from the plugin itself. They are different than the "hooked" functions (explained on the next section)

#Validate the plugin configuration; returns 0 when the HTTPS portal can be armed
function https_portal_check_cert() {

	if [ -z "${AG_HTTPS_PORTAL_DOMAIN}" ]; then
		return 1
	fi
	if [ ! -r "${AG_HTTPS_PORTAL_CERT}" ] || [ ! -r "${AG_HTTPS_PORTAL_KEY}" ]; then
		language_strings "${language}" "https_portal_2" "yellow"
		language_strings "${language}" "https_portal_3" "yellow"
		language_strings "${language}" "https_portal_4" "yellow"
		return 1
	fi
	return 0
}

###### FUNCTION HOOKING: PREHOOK ######

#To prehook airgeddon functions, just define them following this nomenclature name: <plugin_short_name>_prehook_<function_name>

#Prehook for hookable_for_languages function to add the plugin language strings
function https_portal_prehook_hookable_for_languages() {

	arr["ENGLISH","https_portal_1"]="\${green_color}HTTPS portal active: HTTP probes are redirected to https://\${normal_color}\${AG_HTTPS_PORTAL_DOMAIN}\${green_color} (cert: \${normal_color}\${AG_HTTPS_PORTAL_CERT}\${green_color}). Clients will see no certificate warnings\${normal_color}"
	arr["SPANISH","https_portal_1"]="\${green_color}Portal HTTPS activo: las peticiones HTTP se redirigen a https://\${normal_color}\${AG_HTTPS_PORTAL_DOMAIN}\${green_color} (cert: \${normal_color}\${AG_HTTPS_PORTAL_CERT}\${green_color}). Los clientes no verán avisos de certificado\${normal_color}"
	arr["FRENCH","https_portal_1"]="\${green_color}Portail HTTPS actif : les sondes HTTP sont redirigées vers https://\${normal_color}\${AG_HTTPS_PORTAL_DOMAIN}\${green_color} (cert : \${normal_color}\${AG_HTTPS_PORTAL_CERT}\${green_color}). Les clients ne verront aucun avertissement de certificat\${normal_color}"
	arr["CATALAN","https_portal_1"]="\${green_color}Portal HTTPS actiu: les peticions HTTP es redirigeixen a https://\${normal_color}\${AG_HTTPS_PORTAL_DOMAIN}\${green_color} (cert: \${normal_color}\${AG_HTTPS_PORTAL_CERT}\${green_color}). Els clients no veuran avisos de certificat\${normal_color}"
	arr["PORTUGUESE","https_portal_1"]="\${green_color}Portal HTTPS ativo: as sondas HTTP são redirecionadas para https://\${normal_color}\${AG_HTTPS_PORTAL_DOMAIN}\${green_color} (cert: \${normal_color}\${AG_HTTPS_PORTAL_CERT}\${green_color}). Os clientes não verão avisos de certificado\${normal_color}"
	arr["RUSSIAN","https_portal_1"]="\${green_color}HTTPS-портал активен: HTTP-запросы перенаправляются на https://\${normal_color}\${AG_HTTPS_PORTAL_DOMAIN}\${green_color} (сертификат: \${normal_color}\${AG_HTTPS_PORTAL_CERT}\${green_color}). Клиенты не увидят предупреждений о сертификате\${normal_color}"
	arr["GREEK","https_portal_1"]="\${green_color}Η HTTPS πύλη είναι ενεργή: τα HTTP αιτήματα ανακατευθύνονται σε https://\${normal_color}\${AG_HTTPS_PORTAL_DOMAIN}\${green_color} (πιστοποιητικό: \${normal_color}\${AG_HTTPS_PORTAL_CERT}\${green_color}). Οι πελάτες δεν θα δουν προειδοποιήσεις πιστοποιητικού\${normal_color}"
	arr["ITALIAN","https_portal_1"]="\${green_color}Portale HTTPS attivo: le sonde HTTP vengono reindirizzate a https://\${normal_color}\${AG_HTTPS_PORTAL_DOMAIN}\${green_color} (cert: \${normal_color}\${AG_HTTPS_PORTAL_CERT}\${green_color}). I clienti non vedranno avvisi sul certificato\${normal_color}"
	arr["POLISH","https_portal_1"]="\${green_color}Portal HTTPS aktywny: zapytania HTTP są przekierowywane na https://\${normal_color}\${AG_HTTPS_PORTAL_DOMAIN}\${green_color} (certyfikat: \${normal_color}\${AG_HTTPS_PORTAL_CERT}\${green_color}). Klienci nie zobaczą ostrzeżeń o certyfikacie\${normal_color}"
	arr["GERMAN","https_portal_1"]="\${green_color}HTTPS-Portal aktiv: HTTP-Proben werden auf https://\${normal_color}\${AG_HTTPS_PORTAL_DOMAIN}\${green_color} umgeleitet (Zertifikat: \${normal_color}\${AG_HTTPS_PORTAL_CERT}\${green_color}). Clients sehen keine Zertifikatswarnungen\${normal_color}"
	arr["TURKISH","https_portal_1"]="\${green_color}HTTPS portalı etkin: HTTP istekleri https://\${normal_color}\${AG_HTTPS_PORTAL_DOMAIN}\${green_color} adresine yönlendiriliyor (sertifika: \${normal_color}\${AG_HTTPS_PORTAL_CERT}\${green_color}). İstemciler sertifika uyarısı görmez\${normal_color}"
	arr["ARABIC","https_portal_1"]="\${green_color}.لن يرى العملاء أي تحذيرات بشأن الشهادة\${normal_color}\${AG_HTTPS_PORTAL_CERT}\${green_color}(الشهادة: \${normal_color}\${AG_HTTPS_PORTAL_DOMAIN}\${green_color}يتم توجيه طلبات HTTP إلى https://\${normal_color}بوابة HTTPS نشطة:"
	arr["CHINESE","https_portal_1"]="\${green_color}HTTPS 门户已激活：HTTP 探测请求将被重定向到 https://\${normal_color}\${AG_HTTPS_PORTAL_DOMAIN}\${green_color}（证书：\${normal_color}\${AG_HTTPS_PORTAL_CERT}\${green_color}）。客户端不会看到任何证书警告\${normal_color}"

	arr["ENGLISH","https_portal_2"]="\${yellow_color}[https_portal] domain is set to \${normal_color}\${AG_HTTPS_PORTAL_DOMAIN}\${yellow_color} but the certificate or key file is not readable\${normal_color}"
	arr["SPANISH","https_portal_2"]="\${yellow_color}[https_portal] el dominio está configurado como \${normal_color}\${AG_HTTPS_PORTAL_DOMAIN}\${yellow_color} pero el certificado o el archivo de clave no se puede leer\${normal_color}"
	arr["FRENCH","https_portal_2"]="\${yellow_color}[https_portal] le domaine est défini sur \${normal_color}\${AG_HTTPS_PORTAL_DOMAIN}\${yellow_color} mais le certificat ou le fichier de clé n'est pas lisible\${normal_color}"
	arr["CATALAN","https_portal_2"]="\${yellow_color}[https_portal] el domini està establert a \${normal_color}\${AG_HTTPS_PORTAL_DOMAIN}\${yellow_color} però el certificat o el fitxer de clau no es pot llegir\${normal_color}"
	arr["PORTUGUESE","https_portal_2"]="\${yellow_color}[https_portal] o domínio está definido como \${normal_color}\${AG_HTTPS_PORTAL_DOMAIN}\${yellow_color} mas o certificado ou o arquivo de chave não pode ser lido\${normal_color}"
	arr["RUSSIAN","https_portal_2"]="\${yellow_color}[https_portal] домен установлен на \${normal_color}\${AG_HTTPS_PORTAL_DOMAIN}\${yellow_color}, но файл сертификата или ключа недоступен для чтения\${normal_color}"
	arr["GREEK","https_portal_2"]="\${yellow_color}[https_portal] ο τομέας έχει οριστεί σε \${normal_color}\${AG_HTTPS_PORTAL_DOMAIN}\${yellow_color} αλλά το πιστοποιητικό ή το αρχείο κλειδιού δεν είναι αναγνώσιμο\${normal_color}"
	arr["ITALIAN","https_portal_2"]="\${yellow_color}[https_portal] il dominio è impostato su \${normal_color}\${AG_HTTPS_PORTAL_DOMAIN}\${yellow_color} ma il certificato o il file della chiave non è leggibile\${normal_color}"
	arr["POLISH","https_portal_2"]="\${yellow_color}[https_portal] domena jest ustawiona na \${normal_color}\${AG_HTTPS_PORTAL_DOMAIN}\${yellow_color}, ale plik certyfikatu lub klucza jest nieczytelny\${normal_color}"
	arr["GERMAN","https_portal_2"]="\${yellow_color}[https_portal] die Domain ist auf \${normal_color}\${AG_HTTPS_PORTAL_DOMAIN}\${yellow_color} gesetzt, aber die Zertifikat- oder Schlüsseldatei ist nicht lesbar\${normal_color}"
	arr["TURKISH","https_portal_2"]="\${yellow_color}[https_portal] alan adı \${normal_color}\${AG_HTTPS_PORTAL_DOMAIN}\${yellow_color} olarak ayarlandı ancak sertifika veya anahtar dosyası okunamıyor\${normal_color}"
	arr["ARABIC","https_portal_2"]="\${yellow_color}.ملف الشهادة أو المفتاح غير قابل للقراءة\${normal_color}\${AG_HTTPS_PORTAL_DOMAIN}\${yellow_color}[https_portal] تم تعيين النطاق على \${normal_color}"
	arr["CHINESE","https_portal_2"]="\${yellow_color}[https_portal] 域名已设置为 \${normal_color}\${AG_HTTPS_PORTAL_DOMAIN}\${yellow_color}，但证书或密钥文件不可读\${normal_color}"

	arr["ENGLISH","https_portal_3"]="\${yellow_color}[https_portal]   cert: \${normal_color}\${AG_HTTPS_PORTAL_CERT}\${yellow_color}   key: \${normal_color}\${AG_HTTPS_PORTAL_KEY}\${normal_color}"
	arr["SPANISH","https_portal_3"]="\${yellow_color}[https_portal]   cert: \${normal_color}\${AG_HTTPS_PORTAL_CERT}\${yellow_color}   clave: \${normal_color}\${AG_HTTPS_PORTAL_KEY}\${normal_color}"
	arr["FRENCH","https_portal_3"]="\${yellow_color}[https_portal]   cert : \${normal_color}\${AG_HTTPS_PORTAL_CERT}\${yellow_color}   clé : \${normal_color}\${AG_HTTPS_PORTAL_KEY}\${normal_color}"
	arr["CATALAN","https_portal_3"]="\${yellow_color}[https_portal]   cert: \${normal_color}\${AG_HTTPS_PORTAL_CERT}\${yellow_color}   clau: \${normal_color}\${AG_HTTPS_PORTAL_KEY}\${normal_color}"
	arr["PORTUGUESE","https_portal_3"]="\${yellow_color}[https_portal]   cert: \${normal_color}\${AG_HTTPS_PORTAL_CERT}\${yellow_color}   chave: \${normal_color}\${AG_HTTPS_PORTAL_KEY}\${normal_color}"
	arr["RUSSIAN","https_portal_3"]="\${yellow_color}[https_portal]   сертификат: \${normal_color}\${AG_HTTPS_PORTAL_CERT}\${yellow_color}   ключ: \${normal_color}\${AG_HTTPS_PORTAL_KEY}\${normal_color}"
	arr["GREEK","https_portal_3"]="\${yellow_color}[https_portal]   πιστοποιητικό: \${normal_color}\${AG_HTTPS_PORTAL_CERT}\${yellow_color}   κλειδί: \${normal_color}\${AG_HTTPS_PORTAL_KEY}\${normal_color}"
	arr["ITALIAN","https_portal_3"]="\${yellow_color}[https_portal]   cert: \${normal_color}\${AG_HTTPS_PORTAL_CERT}\${yellow_color}   chiave: \${normal_color}\${AG_HTTPS_PORTAL_KEY}\${normal_color}"
	arr["POLISH","https_portal_3"]="\${yellow_color}[https_portal]   certyfikat: \${normal_color}\${AG_HTTPS_PORTAL_CERT}\${yellow_color}   klucz: \${normal_color}\${AG_HTTPS_PORTAL_KEY}\${normal_color}"
	arr["GERMAN","https_portal_3"]="\${yellow_color}[https_portal]   Zertifikat: \${normal_color}\${AG_HTTPS_PORTAL_CERT}\${yellow_color}   Schlüssel: \${normal_color}\${AG_HTTPS_PORTAL_KEY}\${normal_color}"
	arr["TURKISH","https_portal_3"]="\${yellow_color}[https_portal]   sertifika: \${normal_color}\${AG_HTTPS_PORTAL_CERT}\${yellow_color}   anahtar: \${normal_color}\${AG_HTTPS_PORTAL_KEY}\${normal_color}"
	arr["ARABIC","https_portal_3"]="\${yellow_color}\${normal_color}\${AG_HTTPS_PORTAL_KEY}\${yellow_color}المفتاح: \${normal_color}\${AG_HTTPS_PORTAL_CERT}\${yellow_color}[https_portal] الشهادة: \${normal_color}"
	arr["CHINESE","https_portal_3"]="\${yellow_color}[https_portal]   证书：\${normal_color}\${AG_HTTPS_PORTAL_CERT}\${yellow_color}   密钥：\${normal_color}\${AG_HTTPS_PORTAL_KEY}\${normal_color}"

	arr["ENGLISH","https_portal_4"]="\${yellow_color}[https_portal] falling back to plain HTTP portal. To get a zero-warning HTTPS portal, issue a cert with: certbot certonly --manual --preferred-challenges dns -d \${AG_HTTPS_PORTAL_DOMAIN}\${normal_color}"
	arr["SPANISH","https_portal_4"]="\${yellow_color}[https_portal] se vuelve al portal HTTP plano. Para obtener un portal HTTPS sin avisos, emita un certificado con: certbot certonly --manual --preferred-challenges dns -d \${AG_HTTPS_PORTAL_DOMAIN}\${normal_color}"
	arr["FRENCH","https_portal_4"]="\${yellow_color}[https_portal] retour au portail HTTP simple. Pour obtenir un portail HTTPS sans avertissement, émettez un certificat avec : certbot certonly --manual --preferred-challenges dns -d \${AG_HTTPS_PORTAL_DOMAIN}\${normal_color}"
	arr["CATALAN","https_portal_4"]="\${yellow_color}[https_portal] es torna al portal HTTP pla. Per obtenir un portal HTTPS sense avisos, emeteu un certificat amb: certbot certonly --manual --preferred-challenges dns -d \${AG_HTTPS_PORTAL_DOMAIN}\${normal_color}"
	arr["PORTUGUESE","https_portal_4"]="\${yellow_color}[https_portal] voltando ao portal HTTP simples. Para obter um portal HTTPS sem avisos, emita um certificado com: certbot certonly --manual --preferred-challenges dns -d \${AG_HTTPS_PORTAL_DOMAIN}\${normal_color}"
	arr["RUSSIAN","https_portal_4"]="\${yellow_color}[https_portal] откат к обычному HTTP-порталу. Чтобы получить HTTPS-портал без предупреждений, выпустите сертификат: certbot certonly --manual --preferred-challenges dns -d \${AG_HTTPS_PORTAL_DOMAIN}\${normal_color}"
	arr["GREEK","https_portal_4"]="\${yellow_color}[https_portal] επιστροφή στην απλή HTTP πύλη. Για μια HTTPS πύλη χωρίς προειδοποιήσεις, εκδώστε πιστοποιητικό με: certbot certonly --manual --preferred-challenges dns -d \${AG_HTTPS_PORTAL_DOMAIN}\${normal_color}"
	arr["ITALIAN","https_portal_4"]="\${yellow_color}[https_portal] ripiego sul portale HTTP semplice. Per un portale HTTPS senza avvisi, emettere un certificato con: certbot certonly --manual --preferred-challenges dns -d \${AG_HTTPS_PORTAL_DOMAIN}\${normal_color}"
	arr["POLISH","https_portal_4"]="\${yellow_color}[https_portal] powrót do zwykłego portalu HTTP. Aby uzyskać portal HTTPS bez ostrzeżeń, wygeneruj certyfikat poleceniem: certbot certonly --manual --preferred-challenges dns -d \${AG_HTTPS_PORTAL_DOMAIN}\${normal_color}"
	arr["GERMAN","https_portal_4"]="\${yellow_color}[https_portal] Rückfall auf das einfache HTTP-Portal. Für ein HTTPS-Portal ohne Warnungen ein Zertifikat ausstellen mit: certbot certonly --manual --preferred-challenges dns -d \${AG_HTTPS_PORTAL_DOMAIN}\${normal_color}"
	arr["TURKISH","https_portal_4"]="\${yellow_color}[https_portal] düz HTTP portalına geri dönülüyor. Uyarısız bir HTTPS portalı için sertifika oluşturun: certbot certonly --manual --preferred-challenges dns -d \${AG_HTTPS_PORTAL_DOMAIN}\${normal_color}"
	arr["ARABIC","https_portal_4"]="\${yellow_color}\${AG_HTTPS_PORTAL_DOMAIN} -d dns --preferred-challenges --manual certonly certbot :للحصول على بوابة HTTPS بدون تحذيرات، أصدر شهادة باستخدام\${normal_color}[https_portal] العودة إلى بوابة HTTP العادية"
	arr["CHINESE","https_portal_4"]="\${yellow_color}[https_portal] 回退到纯 HTTP 门户。要获得零警告的 HTTPS 门户，请使用以下命令签发证书：certbot certonly --manual --preferred-challenges dns -d \${AG_HTTPS_PORTAL_DOMAIN}\${normal_color}"
}

#Prehook for launch_webserver function to announce the HTTPS portal status
function https_portal_prehook_launch_webserver() {

	if https_portal_check_cert; then
		language_strings "${language}" "https_portal_1" "green"
	fi
	return 0
}

###### FUNCTION HOOKING: POSTHOOK ######

#To posthook airgeddon functions, just define them following this nomenclature name: <plugin_short_name>_posthook_<function_name>

#Posthook for set_webserver_config function to append TLS and HTTP->HTTPS redirect to the generated lighttpd configuration
function https_portal_posthook_set_webserver_config() {

	https_portal_check_cert || return 0

	{
		echo ''
		echo 'server.modules += ("mod_openssl")'
		echo "\$SERVER[\"socket\"] == \"${et_ip_router}:443\" {"
		echo '    ssl.engine = "enable"'
		echo "    ssl.pemfile = \"${AG_HTTPS_PORTAL_CERT}\""
		echo "    ssl.privkey = \"${AG_HTTPS_PORTAL_KEY}\""
		echo '}'
		#shellcheck disable=SC2016
		echo '$HTTP["scheme"] == "http" {'
		echo "    url.redirect = ( \"^/(.*)\" => \"https://${AG_HTTPS_PORTAL_DOMAIN}/\$1\" )"
		echo '    url.redirect-code = 302'
		echo '}'
	} >> "${tmpdir}${webserver_file}"

	return 0
}
