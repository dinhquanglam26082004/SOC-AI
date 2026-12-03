"""Create missing local settings and secrets without changing configured values."""
from pathlib import Path
import secrets

ROOT = Path(__file__).resolve().parent.parent
env = ROOT / '.env'
lines = env.read_text(encoding='utf-8').splitlines() if env.exists() else []
values = {line.split('=', 1)[0].strip(): line.split('=', 1)[1] for line in lines if '=' in line and not line.lstrip().startswith('#')}
defaults = {
    'WAZUH_ENABLED': 'true',
    'OLLAMA_MODEL': 'hf.co/mradermacher/RedSage-Qwen3-8B-DPO-GGUF:Q4_K_M',
    'AGENT_MODEL': 'hf.co/mradermacher/RedSage-Qwen3-8B-DPO-GGUF:Q4_K_M',
    'OLLAMA_MODEL_ALIAS': 'redsage_8b_dpo',
    'OLLAMA_NUM_CTX': '4096',
    'OLLAMA_NUM_PREDICT': '1024',
    'OLLAMA_TIMEOUT': '900',
    'SOC_AI_V2_TIMEOUT': '300',
    'SOC_AI_V2_MODEL_CALLS': '10',
    'SOC_AI_V2_TOOL_CALLS': '12',
    'SOC_AI_V2_TOOL_TIMEOUT': '15',
    'SOC_AI_V2_CONTEXT_CHARS': '9000',
    'SOC_AI_V2_FINAL_RESERVE_SECONDS': '45',
    'SOC_AI_V2_BATCHES_PER_TASK': '3',
    'SOC_AI_V2_MAX_REPLANS': '2',
}
for key in ('WAZUH_WEBHOOK_TOKEN', 'WAZUH_ENROLLMENT_PASSWORD'):
    if key not in values:
        defaults[key] = secrets.token_hex(24)
missing = {key: value for key, value in defaults.items() if key not in values}
if missing:
    with env.open('a', encoding='utf-8', newline='\n') as output:
        if lines and lines[-1]:
            output.write('\n')
        output.writelines(f'{key}={value}\n' for key, value in missing.items())
values.update(missing)
folder = ROOT / 'secrets'
folder.mkdir(exist_ok=True)
password_file = folder / 'authd.pass'
if not password_file.exists():
    password_file.write_text(values['WAZUH_ENROLLMENT_PASSWORD'] + '\n', encoding='utf-8', newline='\n')
print('Local configuration is ready. Secret values are not displayed.')
