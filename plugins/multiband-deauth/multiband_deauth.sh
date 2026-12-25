#!/usr/bin/env bash
# Global shellcheck disabled warnings
# shellcheck disable=SC2034,SC2154

###### GENERIC PLUGIN VARS ######

#Resolve the directory this plugin file lives in (works for both system and user plugin dirs)
MBD_PLUGIN_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" &> /dev/null && pwd)/"

plugin_name="Multi-band WPA Deauth"
plugin_description="Deauthenticates clients from every AP sharing the target ESSID across 2.4 GHz, 5 GHz and 6 GHz (band steering counter-measure)"
plugin_author="skinnypuppy"

#Enabled 1 / Disabled 0 - Set this plugin as enabled - Default value 1
plugin_enabled=1

###### PLUGIN REQUIREMENTS ######

plugin_minimum_ag_affected_version="12.01"
plugin_maximum_ag_affected_version=""
plugin_distros_supported=("*")

plugin_wpa3_menu_option_function="multiband_deauth_option"
plugin_wpa3_menu_option_language_string="multiband_deauth_menu_option"

###### FUNCTION HOOKING: PREHOOK ######

function multiband_deauth_prehook_hookable_for_languages() {

	arr["ENGLISH","multiband_deauth_menu_option"]="Multi-band WPA deauth (all bands)"
	arr["SPANISH","multiband_deauth_menu_option"]="Desautenticaci\u00f3n WPA multi-banda (todas las bandas)"
	arr["FRENCH","multiband_deauth_menu_option"]="\${pending_of_translation} D\u00e9authentification WPA multi-bande (toutes les bandes)"
	arr["CATALAN","multiband_deauth_menu_option"]="\${pending_of_translation} Desautenticaci\u00f3 WPA multi-banda (totes les bandes)"
	arr["PORTUGUESE","multiband_deauth_menu_option"]="\${pending_of_translation} Desautentica\u00e7\u00e3o WPA multi-banda (todas as bandas)"
	arr["RUSSIAN","multiband_deauth_menu_option"]="\${pending_of_translation} Многочастотная деавтентификация WPA (все диапазоны)"
	arr["GREEK","multiband_deauth_menu_option"]="\${pending_of_translation} Multi-band WPA deauth (all bands)"
	arr["ITALIAN","multiband_deauth_menu_option"]="\${pending_of_translation} Deauthentificazione WPA multi-banda (tutte le bande)"
	arr["POLISH","multiband_deauth_menu_option"]="\${pending_of_translation} Wielopasmowe odauthentyzowanie WPA (wszystkie pasma)"
	arr["GERMAN","multiband_deauth_menu_option"]="Mehrband-WPA-Deauth (alle B\u00e4nder)"
	arr["TURKISH","multiband_deauth_menu_option"]="\${pending_of_translation} \u00c7ok bantl\u0131 WPA deauth (t\u00fcm bantlar)"
	arr["ARABIC","multiband_deauth_menu_option"]="\${pending_of_translation} إلغاء مصادقة WPA متعدد النطاقات (جميع النطاقات)"
	arr["CHINESE","multiband_deauth_menu_option"]="\${pending_of_translation} 多频段 WPA 脱认证 (所有频段)"
	wpa3_hints+=("multiband_deauth_1")

	arr["ENGLISH","multiband_deauth_1"]="Clients roam between bands (band steering): deauth them off 2.4 GHz and they jump to 5/6 GHz. This plugin finds every AP sharing the target ESSID across all bands and deauths on each channel. WPA3/6 GHz clients require PMF, so deauth has no effect on them - pair with the WPA3-SAE Formal Attacks plugin."
	arr["SPANISH","multiband_deauth_1"]="Los clientes navegan entre bandas (band steering): desautent\u00edquelos de 2.4 GHz y saltan a 5/6 GHz. Este plugin encuentra cada AP que comparte el ESSID en todas las bandas y desautentica en cada canal. Los clientes WPA3/6 GHz requieren PMF, por lo que la desautenticaci\u00f3n no les afecta - use con el plugin WPA3-SAE Formal Attacks."
	arr["FRENCH","multiband_deauth_1"]="\${pending_of_translation} Les clients naviguent entre bandes (band steering)..."
	arr["CATALAN","multiband_deauth_1"]="\${pending_of_translation} Els clients navegen entre bandes (band steering)..."
	arr["PORTUGUESE","multiband_deauth_1"]="\${pending_of_translation} Os clientes navegam entre bandas (band steering)..."
	arr["RUSSIAN","multiband_deauth_1"]="\${pending_of_translation} Клиенты перемещаются между диапазонами (band steering)..."
	arr["GREEK","multiband_deauth_1"]="\${pending_of_translation} Multi-band WPA deauth (band steering counter-measure)"
	arr["ITALIAN","multiband_deauth_1"]="\${pending_of_translation} I clienti navigano tra bande (band steering)..."
	arr["POLISH","multiband_deauth_1"]="\${pending_of_translation} Klienci przechodzą między pasmami (band steering)..."
	arr["GERMAN","multiband_deauth_1"]="Clients wechseln zwischen B\u00e4ndern (band steering)..."
	arr["TURKISH","multiband_deauth_1"]="\${pending_of_translation} \u00c7astalar bantlar aras\u0131na ge\u00e7er (band steering)..."
	arr["ARABIC","multiband_deauth_1"]="\${pending_of_translation} العملاء يتنقلون بين النطاقات (band steering)..."
	arr["CHINESE","multiband_deauth_1"]="\${pending_of_translation} 客户端在频段间漫游（band steering）..."
	wpa3_hints+=("multiband_deauth_2")

	arr["ENGLISH","multiband_deauth_2"]="This attack requires to have python3.6+ installed on your system"
	arr["SPANISH","multiband_deauth_2"]="Este ataque requiere tener python3.6+ instalado en el sistema"
	arr["FRENCH","multiband_deauth_2"]="\${pending_of_translation} Cette attaque nécessite d'avoir python3.6+ installé sur le système"
	arr["CATALAN","multiband_deauth_2"]="\${pending_of_translation} Aquest atac requereix tenir python3.6+ instal·lat al sistema"
	arr["PORTUGUESE","multiband_deauth_2"]="\${pending_of_translation} Este ataque requer python3.6+ instalado no sistema"
	arr["RUSSIAN","multiband_deauth_2"]="\${pending_of_translation} Для этой атаки необходимо, чтобы в системе был установлен python3.6+"
	arr["GREEK","multiband_deauth_2"]="\${pending_of_translation} Αυτή η επίθεση απαιτεί την εγκατάσταση python3.6+ στο σύστημα"
	arr["ITALIAN","multiband_deauth_2"]="\${pending_of_translation} Questo attacco richiede che python3.6+ sia installato nel sistema"
	arr["POLISH","multiband_deauth_2"]="\${pending_of_translation} Ten atak wymaga zainstalowania python3.6+ w systemie"
	arr["GERMAN","multiband_deauth_2"]="Für diesen Angriff muss python3.6+ auf dem System installiert sein"
	arr["TURKISH","multiband_deauth_2"]="\${pending_of_translation} Bu saldırı için sisteminizde python3.6+ kurulu olmalıdır"
	arr["ARABIC","multiband_deauth_2"]="\${pending_of_translation} يتطلب هذا الهجوم تثبيت python3.6+ على النظام"
	arr["CHINESE","multiband_deauth_2"]="\${pending_of_translation} 此攻击需要在系统上安装 python3.6+"

	arr["ENGLISH","multiband_deauth_3"]="The python3 script required as part of this plugin to run this attack is missing. Please make sure that the file \"\${normal_color}multiband_deauth.py\${red_color}\" exists and that it is in the plugins dir next to the \"\${normal_color}multiband_deauth.sh\${red_color}\" file"
	arr["SPANISH","multiband_deauth_3"]="El script de python3 requerido como parte de este plugin para ejecutar este ataque no se encuentra. Por favor, asegúrate de que existe el fichero \"\${normal_color}multiband_deauth.py\${red_color}\" y que está en la carpeta de plugins junto al fichero \"\${normal_color}multiband_deauth.sh\${red_color}\""
	arr["FRENCH","multiband_deauth_3"]="\${pending_of_translation} Le script python3 requis pour exécuter cette attaque est manquant. Assurez-vous que le fichier \"\${normal_color}multiband_deauth.py\${red_color}\" existe et se trouve dans le dossier plugins à côté du fichier \"\${normal_color}multiband_deauth.sh\${red_color}\""
	arr["CATALAN","multiband_deauth_3"]="\${pending_of_translation} El script de python3 requerit per executar aquest atac no es troba. Assegureu-vos que existeix el fitxer \"\${normal_color}multiband_deauth.py\${red_color}\" i que està a la carpeta de plugins al costat del fitxer \"\${normal_color}multiband_deauth.sh\${red_color}\""
	arr["PORTUGUESE","multiband_deauth_3"]="\${pending_of_translation} O script python3 necessário para executar este ataque está ausente. Verifique se o arquivo \"\${normal_color}multiband_deauth.py\${red_color}\" existe e está na pasta de plugins junto ao arquivo \"\${normal_color}multiband_deauth.sh\${red_color}\""
	arr["RUSSIAN","multiband_deauth_3"]="\${pending_of_translation} Скрипт python3, необходимый для запуска этой атаки, отсутствует. Убедитесь, что файл \"\${normal_color}multiband_deauth.py\${red_color}\" существует и находится в папке plugins рядом с файлом \"\${normal_color}multiband_deauth.sh\${red_color}\""
	arr["GREEK","multiband_deauth_3"]="\${pending_of_translation} Το script python3 που απαιτείται για αυτή την επίθεση λείπει. Βεβαιωθείτε ότι το αρχείο \"\${normal_color}multiband_deauth.py\${red_color}\" υπάρχει και βρίσκεται στον φάκελο plugins δίπλα στο αρχείο \"\${normal_color}multiband_deauth.sh\${red_color}\""
	arr["ITALIAN","multiband_deauth_3"]="\${pending_of_translation} Lo script python3 richiesto per eseguire questo attacco è assente. Assicurati che il file \"\${normal_color}multiband_deauth.py\${red_color}\" esista e sia nella cartella dei plugin accanto al file \"\${normal_color}multiband_deauth.sh\${red_color}\""
	arr["POLISH","multiband_deauth_3"]="\${pending_of_translation} Skrypt python3 wymagany do przeprowadzenia tego ataku nie istnieje. Upewnij się, że plik \"\${normal_color}multiband_deauth.py\${red_color}\" istnieje i znajduje się w folderze plugins obok pliku \"\${normal_color}multiband_deauth.sh\${red_color}\""
	arr["GERMAN","multiband_deauth_3"]="Das python3-Skript, das für diesen Angriff erforderlich ist, fehlt. Bitte stelle sicher, dass die Datei \"\${normal_color}multiband_deauth.py\${red_color}\" vorhanden ist und sich im Plugin-Ordner neben der Datei \"\${normal_color}multiband_deauth.sh\${red_color}\" befindet"
	arr["TURKISH","multiband_deauth_3"]="\${pending_of_translation} Bu saldırıyı çalıştırmak için gereken python3 betiği eksik. Lütfen \"\${normal_color}multiband_deauth.py\${red_color}\" dosyasının mevcut olduğundan ve plugins klasöründe \"\${normal_color}multiband_deauth.sh\${red_color}\" dosyasının yanında bulunduğundan emin ol"
	arr["ARABIC","multiband_deauth_3"]="\${pending_of_translation} سكربت python3 المطلوب لتشغيل هذا الهجوم غير موجود. يرجى التأكد من وجود الملف \"\${normal_color}multiband_deauth.py\${red_color}\" في مجلد الإضافات بجانب الملف \"\${normal_color}multiband_deauth.sh\${red_color}\""
	arr["CHINESE","multiband_deauth_3"]="\${pending_of_translation} 运行此攻击所需的 python3 脚本缺失。请确保文件 \"\${normal_color}multiband_deauth.py\${red_color}\" 存在，并位于插件目录中 \"\${normal_color}multiband_deauth.sh\${red_color}\" 文件旁边"
}

###### CUSTOM FUNCTIONS ######

function multiband_deauth_python3_script_validation() {
	if ! [ -f "${MBD_PLUGIN_DIR}multiband_deauth.py" ]; then
		echo
		language_strings "${language}" "multiband_deauth_3" "red"
		language_strings "${language}" 115 "read"
		return 1
	fi
	return 0
}

function multiband_deauth_python3_validation() {
	if ! hash python3 2> /dev/null; then
		if ! hash python 2> /dev/null; then
			echo
			language_strings "${language}" "multiband_deauth_2" "red"
			language_strings "${language}" 115 "read"
			return 1
		else
			local python_major python_minor python_version_raw
			python_version_raw=$(python -V 2>&1)
			if [[ "${python_version_raw}" =~ ([0-9]+)\.([0-9]+) ]]; then
				python_major="${BASH_REMATCH[1]}"
				python_minor="${BASH_REMATCH[2]}"
			else
				python_major=0
				python_minor=0
			fi
			if [[ "${python_major}" -lt 3 ]] || { [[ "${python_major}" -eq 3 ]] && [[ "${python_minor}" -lt 6 ]]; }; then
				echo
				language_strings "${language}" "multiband_deauth_2" "red"
				language_strings "${language}" 115 "read"
				return 1
			fi
			python3="python"
		fi
	else
		local python_major python_minor python_version_raw
		python_version_raw=$(python3 -V 2>&1)
		if [[ "${python_version_raw}" =~ ([0-9]+)\.([0-9]+) ]]; then
			python_major="${BASH_REMATCH[1]}"
			python_minor="${BASH_REMATCH[2]}"
		else
			python_major=0
			python_minor=0
		fi
		if [[ "${python_major}" -lt 3 ]] || { [[ "${python_major}" -eq 3 ]] && [[ "${python_minor}" -lt 6 ]]; }; then
			echo
			language_strings "${language}" "multiband_deauth_2" "red"
			language_strings "${language}" 115 "read"
			return 1
		fi
		python3="python3"
	fi
	return 0
}

###### MENU ENTRY POINT ######

function multiband_deauth_option() {
	debug_print
	get_aircrack_version

	if ! validate_aircrack_wpa3_version; then
		echo
		language_strings "${language}" 763 "red"
		language_strings "${language}" 115 "read"
		return 1
	fi
	if ! multiband_deauth_python3_validation; then return 1; fi
	if ! multiband_deauth_python3_script_validation; then return 1; fi

	if [[ -z ${bssid} ]] || [[ -z ${essid} ]] || [[ -z ${channel} ]]; then
		echo
		language_strings "${language}" 125 "yellow"
		language_strings "${language}" 115 "read"
		if ! explore_for_targets_option "WPA3"; then return 1; fi
	fi

	if ! check_monitor_enabled "${interface}"; then
		echo
		language_strings "${language}" 14 "red"
		language_strings "${language}" 115 "read"
		return 1
	fi

	echo
	language_strings "${language}" "multiband_deauth_1" "blue"
	echo
	language_strings "${language}" "multiband_deauth_2" "red"
	language_strings "${language}" 115 "read"

	exec_multiband_deauth
}

function exec_multiband_deauth() {
	debug_print
	iw dev "${interface}" set channel "${channel}" > /dev/null 2>&1
	recalculate_windows_sizes
	manage_output "+j -bg \"#000000\" -fg \"#FF6347\" -geometry ${g1_topright_window} -T \"Multi-band WPA Deauth\"" \
	"${python3} ${MBD_PLUGIN_DIR}multiband_deauth.py ${essid} ${interface} ${language} ${bssid}:${channel}" \
	"Multi-band WPA Deauth" "active"

	if ! wait_for_process "${python3} ${MBD_PLUGIN_DIR}multiband_deauth.py ${essid} ${interface} ${language} ${bssid}:${channel}" \
	"Multi-band WPA Deauth"; then
		return 1
	fi
}
