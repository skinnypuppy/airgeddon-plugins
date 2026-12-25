#!/usr/bin/env bash
# Global shellcheck disabled warnings
# shellcheck disable=SC2034,SC2154

###### GENERIC PLUGIN VARS ######

#Resolve the directory this plugin file lives in (works for both system and user plugin dirs)
WFA_PLUGIN_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" &> /dev/null && pwd)/"

plugin_name="WPA3-SAE Formal Attacks"
plugin_description="Runs the 13 formal WPA3-SAE attacks (commit flood, reflection, deadlock, zero scalar, invalid curve, downgrade, password identifier stalls, anti-clogging boundary and silent discard tests) from the Formal Attack Suite"
plugin_author="skinnypuppy"

#Enabled 1 / Disabled 0 - Set this plugin as enabled - Default value 1
plugin_enabled=1

###### PLUGIN REQUIREMENTS ######

plugin_minimum_ag_affected_version="12.01"
plugin_maximum_ag_affected_version=""
plugin_distros_supported=("*")

plugin_wpa3_menu_option_function="wpa3_formal_attacks_option"
plugin_wpa3_menu_option_language_string="wpa3_formal_attacks_menu_option"

###### FUNCTION HOOKING: PREHOOK ######

function wpa3_formal_attacks_prehook_hookable_for_languages() {

	arr["ENGLISH","wpa3_formal_attacks_menu_option"]="WPA3-SAE Formal attacks suite"
	arr["SPANISH","wpa3_formal_attacks_menu_option"]="Suite de ataques formales WPA3-SAE"
	arr["FRENCH","wpa3_formal_attacks_menu_option"]="\${pending_of_translation} Suite d'attaques formelles WPA3-SAE"
	arr["CATALAN","wpa3_formal_attacks_menu_option"]="\${pending_of_translation} Suite d'atacs formals WPA3-SAE"
	arr["PORTUGUESE","wpa3_formal_attacks_menu_option"]="\${pending_of_translation} Suite de ataques formais WPA3-SAE"
	arr["RUSSIAN","wpa3_formal_attacks_menu_option"]="\${pending_of_translation} Набор формальных атак WPA3-SAE"
	arr["GREEK","wpa3_formal_attacks_menu_option"]="\${pending_of_translation} Σουίτα επίσημων επιθέσεων WPA3-SAE"
	arr["ITALIAN","wpa3_formal_attacks_menu_option"]="\${pending_of_translation} Suite di attacchi formali WPA3-SAE"
	arr["POLISH","wpa3_formal_attacks_menu_option"]="\${pending_of_translation} Zestaw formalnych ataków WPA3-SAE"
	arr["GERMAN","wpa3_formal_attacks_menu_option"]="WPA3-SAE Formale Angriffe Suite"
	arr["TURKISH","wpa3_formal_attacks_menu_option"]="\${pending_of_translation} WPA3-SAE Formal saldırı seti"
	arr["ARABIC","wpa3_formal_attacks_menu_option"]="\${pending_of_translation} حزمة الهجمات الرسمية WPA3-SAE"
	arr["CHINESE","wpa3_formal_attacks_menu_option"]="\${pending_of_translation} WPA3-SAE 形式化攻击套件"

	arr["ENGLISH","wpa3_formal_attacks_1"]="WPA3-SAE Formal attacks implements the 13 protocol-level attacks from 'What a Mesh' (arXiv:2603.23352v1) and Dragonblood: commit flood, reflection, resource drain, deadlock, zero scalar, invalid curve, group downgrade, open auth flood, password identifier stalls and conflicts, tiebreaker deadlock, anti-clogging boundary and silent discard tests"
	arr["SPANISH","wpa3_formal_attacks_1"]="Los ataques formales WPA3-SAE implementan los 13 ataques a nivel de protocolo de 'What a Mesh' (arXiv:2603.23352v1) y Dragonblood: inundación de commits, reflexión, agotamiento de recursos, deadlock, escalar cero, curva inválida, downgrade de grupo, inundación de open auth, estancos y conflictos de password identifier, deadlock de tiebreaker, pruebas de límite anti-clogging y descarte silencioso"
	arr["FRENCH","wpa3_formal_attacks_1"]="\${pending_of_translation} Les attaques formelles WPA3-SAE implémentent les 13 attaques au niveau protocole de 'What a Mesh' (arXiv:2603.23352v1) et Dragonblood"
	arr["CATALAN","wpa3_formal_attacks_1"]="\${pending_of_translation} Els atacs formals WPA3-SAE implementen els 13 atacs a nivell de protocol de 'What a Mesh' (arXiv:2603.23352v1) i Dragonblood"
	arr["PORTUGUESE","wpa3_formal_attacks_1"]="\${pending_of_translation} Os ataques formais WPA3-SAE implementam os 13 ataques de nível de protocolo de 'What a Mesh' (arXiv:2603.23352v1) e Dragonblood"
	arr["RUSSIAN","wpa3_formal_attacks_1"]="\${pending_of_translation} Формальные атаки WPA3-SAE реализуют 13 атак уровня протокола из 'What a Mesh' (arXiv:2603.23352v1) и Dragonblood"
	arr["GREEK","wpa3_formal_attacks_1"]="\${pending_of_translation} Οι επίσημες επιθέσεις WPA3-SAE υλοποιούν τις 13 επιθέσεις επιπέδου πρωτοκόλλου από το 'What a Mesh' (arXiv:2603.23352v1) και Dragonblood"
	arr["ITALIAN","wpa3_formal_attacks_1"]="\${pending_of_translation} Gli attacchi formali WPA3-SAE implementano i 13 attacchi a livello di protocollo di 'What a Mesh' (arXiv:2603.23352v1) e Dragonblood"
	arr["POLISH","wpa3_formal_attacks_1"]="\${pending_of_translation} Formalne ataki WPA3-SAE implementują 13 ataków na poziomie protokołu z 'What a Mesh' (arXiv:2603.23352v1) i Dragonblood"
	arr["GERMAN","wpa3_formal_attacks_1"]="WPA3-SAE Formale Angriffe implementiert die 13 Protokoll-Angriffe aus 'What a Mesh' (arXiv:2603.23352v1) und Dragonblood"
	arr["TURKISH","wpa3_formal_attacks_1"]="\${pending_of_translation} WPA3-SAE Formal saldırıları, 'What a Mesh' (arXiv:2603.23352v1) ve Dragonblood'daki 13 protokol düzeyi saldırıyı uygular"
	arr["ARABIC","wpa3_formal_attacks_1"]="\${pending_of_translation} الهجمات الرسمية WPA3-SAE تنفذ 13 هجوماً على مستوى البروتوكول من 'What a Mesh' وDragonblood"
	arr["CHINESE","wpa3_formal_attacks_1"]="\${pending_of_translation} WPA3-SAE 形式化攻击实现了《What a Mesh》(arXiv:2603.23352v1) 和 Dragonblood 的 13 种协议层攻击"
	wpa3_hints+=("wpa3_formal_attacks_1")

	arr["ENGLISH","wpa3_formal_attacks_2"]="This attack requires to have python3.6+ installed on your system"
	arr["SPANISH","wpa3_formal_attacks_2"]="Este ataque requiere tener python3.6+ instalado en el sistema"
	arr["FRENCH","wpa3_formal_attacks_2"]="\${pending_of_translation} Cette attaque nécessite d'avoir python3.6+ installé sur le système"
	arr["CATALAN","wpa3_formal_attacks_2"]="\${pending_of_translation} Aquest atac requereix tenir python3.6+ instal·lat al sistema"
	arr["PORTUGUESE","wpa3_formal_attacks_2"]="\${pending_of_translation} Este ataque requer python3.6+ instalado no sistema"
	arr["RUSSIAN","wpa3_formal_attacks_2"]="\${pending_of_translation} Для этой атаки необходимо, чтобы в системе был установлен python3.6+"
	arr["GREEK","wpa3_formal_attacks_2"]="\${pending_of_translation} Αυτή η επίθεση απαιτεί την εγκατάσταση python3.6+ στο σύστημα"
	arr["ITALIAN","wpa3_formal_attacks_2"]="\${pending_of_translation} Questo attacco richiede che python3.6+ sia installato nel sistema"
	arr["POLISH","wpa3_formal_attacks_2"]="\${pending_of_translation} Ten atak wymaga zainstalowania python3.6+ w systemie"
	arr["GERMAN","wpa3_formal_attacks_2"]="Für diesen Angriff muss python3.6+ auf dem System installiert sein"
	arr["TURKISH","wpa3_formal_attacks_2"]="\${pending_of_translation} Bu saldırı için sisteminizde python3.6+ kurulu olmalıdır"
	arr["ARABIC","wpa3_formal_attacks_2"]="\${pending_of_translation} يتطلب هذا الهجوم تثبيت python3.6+ على النظام"
	arr["CHINESE","wpa3_formal_attacks_2"]="\${pending_of_translation} 此攻击需要在系统上安装 python3.6+"

	arr["ENGLISH","wpa3_formal_attacks_3"]="The python3 script required as part of this plugin to run this attack is missing. Please make sure that the file \"\${normal_color}wpa3_formal_attacks.py\${red_color}\" exists and that it is in the plugins dir next to the \"\${normal_color}wpa3_formal_attacks.sh\${red_color}\" file"
	arr["SPANISH","wpa3_formal_attacks_3"]="El script de python3 requerido como parte de este plugin para ejecutar este ataque no se encuentra. Por favor, asegúrate de que existe el fichero \"\${normal_color}wpa3_formal_attacks.py\${red_color}\" y que está en la carpeta de plugins junto al fichero \"\${normal_color}wpa3_formal_attacks.sh\${red_color}\""
	arr["FRENCH","wpa3_formal_attacks_3"]="\${pending_of_translation} Le script python3 requis pour exécuter cette attaque est manquant. Assurez-vous que le fichier \"\${normal_color}wpa3_formal_attacks.py\${red_color}\" existe et se trouve dans le dossier plugins à côté du fichier \"\${normal_color}wpa3_formal_attacks.sh\${red_color}\""
	arr["CATALAN","wpa3_formal_attacks_3"]="\${pending_of_translation} El script de python3 requerit per executar aquest atac no es troba. Assegureu-vos que existeix el fitxer \"\${normal_color}wpa3_formal_attacks.py\${red_color}\" i que està a la carpeta de plugins al costat del fitxer \"\${normal_color}wpa3_formal_attacks.sh\${red_color}\""
	arr["PORTUGUESE","wpa3_formal_attacks_3"]="\${pending_of_translation} O script python3 necessário para executar este ataque está ausente. Verifique se o arquivo \"\${normal_color}wpa3_formal_attacks.py\${red_color}\" existe e está na pasta de plugins junto ao arquivo \"\${normal_color}wpa3_formal_attacks.sh\${red_color}\""
	arr["RUSSIAN","wpa3_formal_attacks_3"]="\${pending_of_translation} Скрипт python3, необходимый для запуска этой атаки, отсутствует. Убедитесь, что файл \"\${normal_color}wpa3_formal_attacks.py\${red_color}\" существует и находится в папке plugins рядом с файлом \"\${normal_color}wpa3_formal_attacks.sh\${red_color}\""
	arr["GREEK","wpa3_formal_attacks_3"]="\${pending_of_translation} Το script python3 που απαιτείται για αυτή την επίθεση λείπει. Βεβαιωθείτε ότι το αρχείο \"\${normal_color}wpa3_formal_attacks.py\${red_color}\" υπάρχει και βρίσκεται στον φάκελο plugins δίπλα στο αρχείο \"\${normal_color}wpa3_formal_attacks.sh\${red_color}\""
	arr["ITALIAN","wpa3_formal_attacks_3"]="\${pending_of_translation} Lo script python3 richiesto per eseguire questo attacco è assente. Assicurati che il file \"\${normal_color}wpa3_formal_attacks.py\${red_color}\" esista e sia nella cartella dei plugin accanto al file \"\${normal_color}wpa3_formal_attacks.sh\${red_color}\""
	arr["POLISH","wpa3_formal_attacks_3"]="\${pending_of_translation} Skrypt python3 wymagany do przeprowadzenia tego ataku nie istnieje. Upewnij się, że plik \"\${normal_color}wpa3_formal_attacks.py\${red_color}\" istnieje i znajduje się w folderze plugins obok pliku \"\${normal_color}wpa3_formal_attacks.sh\${red_color}\""
	arr["GERMAN","wpa3_formal_attacks_3"]="Das python3-Skript, das für diesen Angriff erforderlich ist, fehlt. Bitte stelle sicher, dass die Datei \"\${normal_color}wpa3_formal_attacks.py\${red_color}\" vorhanden ist und sich im Plugin-Ordner neben der Datei \"\${normal_color}wpa3_formal_attacks.sh\${red_color}\" befindet"
	arr["TURKISH","wpa3_formal_attacks_3"]="\${pending_of_translation} Bu saldırıyı çalıştırmak için gereken python3 betiği eksik. Lütfen \"\${normal_color}wpa3_formal_attacks.py\${red_color}\" dosyasının mevcut olduğundan ve plugins klasöründe \"\${normal_color}wpa3_formal_attacks.sh\${red_color}\" dosyasının yanında bulunduğundan emin ol"
	arr["ARABIC","wpa3_formal_attacks_3"]="\${pending_of_translation} سكربت python3 المطلوب لتشغيل هذا الهجوم غير موجود. يرجى التأكد من وجود الملف \"\${normal_color}wpa3_formal_attacks.py\${red_color}\" في مجلد الإضافات بجانب الملف \"\${normal_color}wpa3_formal_attacks.sh\${red_color}\""
	arr["CHINESE","wpa3_formal_attacks_3"]="\${pending_of_translation} 运行此攻击所需的 python3 脚本缺失。请确保文件 \"\${normal_color}wpa3_formal_attacks.py\${red_color}\" 存在，并位于插件目录中 \"\${normal_color}wpa3_formal_attacks.sh\${red_color}\" 文件旁边"
}

###### CUSTOM FUNCTIONS ######

function wpa3_formal_attacks_python3_script_validation() {
	if ! [ -f "${WFA_PLUGIN_DIR}wpa3_formal_attacks.py" ]; then
		echo
		language_strings "${language}" "wpa3_formal_attacks_3" "red"
		language_strings "${language}" 115 "read"
		return 1
	fi
	return 0
}

function wpa3_formal_attacks_python3_validation() {
	if ! hash python3 2> /dev/null; then
		if ! hash python 2> /dev/null; then
			echo
			language_strings "${language}" "wpa3_formal_attacks_2" "red"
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
				language_strings "${language}" "wpa3_formal_attacks_2" "red"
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
			language_strings "${language}" "wpa3_formal_attacks_2" "red"
			language_strings "${language}" 115 "read"
			return 1
		fi
		python3="python3"
	fi
	return 0
}

###### MENU ENTRY POINT ######

function wpa3_formal_attacks_option() {
	debug_print
	get_aircrack_version

	if ! validate_aircrack_wpa3_version; then
		echo
		language_strings "${language}" 763 "red"
		language_strings "${language}" 115 "read"
		return 1
	fi
	if ! wpa3_formal_attacks_python3_validation; then return 1; fi
	if ! wpa3_formal_attacks_python3_script_validation; then return 1; fi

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

	if ! validate_wpa3_network; then return 1; fi
	if ! validate_network_type "personal"; then return 1; fi

	echo
	language_strings "${language}" "wpa3_formal_attacks_1" "blue"
	echo
	language_strings "${language}" 32 "green"
	echo
	language_strings "${language}" 33 "yellow"
	language_strings "${language}" 4 "read"

	exec_wpa3_formal_attacks
}

function exec_wpa3_formal_attacks() {
	debug_print
	iw dev "${interface}" set channel "${channel}" > /dev/null 2>&1
	recalculate_windows_sizes
	manage_output "+j -bg \"#000000\" -fg \"#00FF7F\" -geometry ${g1_topright_window} -T \"WPA3-SAE Formal Attacks\"" \
	"${python3} ${WFA_PLUGIN_DIR}wpa3_formal_attacks.py ${bssid} ${channel} ${interface} ${language}" \
	"WPA3-SAE Formal Attacks" "active"

	if ! wait_for_process "${python3} ${WFA_PLUGIN_DIR}wpa3_formal_attacks.py ${bssid} ${channel} ${interface} ${language}" \
	"WPA3-SAE Formal Attacks"; then
		return 1
	fi
}
