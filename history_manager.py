import json
import os

# اسم الملف الذي سيخزن النتائج
HISTORY_FILE = "scan_history.json"


# إنشاء ملف فارغ إذا لم يكن موجود
if not os.path.exists(HISTORY_FILE):
    with open(HISTORY_FILE, "w") as f:
        json.dump([], f)


# حفظ نتيجة جديدة
def save_scan(scan_data):

    # قراءة البيانات القديمة
    with open(HISTORY_FILE, "r") as f:
        history = json.load(f)

    # إضافة النتيجة الجديدة
    history.append(scan_data)

    # حفظ البيانات مرة أخرى
    with open(HISTORY_FILE, "w") as f:
        json.dump(history, f, indent=4)


# جلب كل النتائج
def load_history():

    with open(HISTORY_FILE, "r") as f:
        return json.load(f)
