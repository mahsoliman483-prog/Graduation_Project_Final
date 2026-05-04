# تقرير شرح كود مسار الذكاء الاصطناعي

هذا التقرير يشرح الملفات الأساسية المسؤولة عن تحويل الباكيتس إلى flows، ثم استخراج features، ثم normalization، ثم تمريرها للموديل، ثم إنتاج prediction أو block rule.

## الصورة العامة

المسار الكامل:

```text
kernel/shared memory packets
-> FlowTable
-> Flow objects
-> FeatureBuilder
-> raw X matrix, shape (n, 60)
-> normalize_features using scaler_Normalization.pkl
-> XGBModel
-> PredictionResult + BlockRuleV1
-> HIMPipeline filters
-> GUI alert / kernel block rule
```

## src/flow_builder/flow.py

الملف ده مسؤول عن تمثيل flow واحد وتجميع كل الإحصائيات الخام التي سنحتاجها لاستخراج 60 feature.

### الثوابت

- `TCP_FIN`, `TCP_SYN`, `TCP_RST`, `TCP_PSH`, `TCP_ACK`, `TCP_URG`, `TCP_ECE`, `TCP_CWR`
  - ماسكات TCP flags.
  - بتستخدم لمعرفة هل الباكيت فيها SYN أو ACK أو FIN إلخ.

- `_WELL_KNOWN_MAX`, `_REGISTERED_MAX`
  - حدود البورتات المعروفة والمسجلة.
  - `_REGISTERED_MAX = 49151` يستخدم للتمييز بين server port و ephemeral/client port.

### الدوال

#### `_is_server_port(port: int) -> bool`

ترجع `True` لو البورت يعتبر server/registered port.

الهدف:
- تحديد مين ناحية السيرفر ومين ناحية العميل.
- مهم جدًا لأن `Destination_Port` في CIC-IDS غالبًا هو بورت الخدمة، مثل 80 أو 443 أو 22.

#### `_ip_to_str(raw: np.ndarray, ip_version: int) -> str`

تحول IP المخزن كـ bytes داخل numpy record إلى string.

مثال:
- IPv4 bytes -> `"192.168.1.10"`
- IPv6 bytes -> IPv6 string

#### `_payload_len(pkt: np.void) -> int`

تحسب طول الـ payload فقط، وليس طول الباكيت كامل.

المنطق:
- `wire_len` يحتوي IP header + TCP/UDP header + payload.
- الدالة تطرح:
  - IPv4 header = 20 bytes
  - IPv6 header = 40 bytes
  - TCP header = 20 bytes
  - UDP header = 8 bytes

ليه مهمة؟
- CICFlowMeter يعتمد على payload length في packet length features.
- لذلك الكود يحاول يجعل runtime features مشابهة لبيانات التدريب.

#### `_hdr_len(proto: int) -> int`

ترجع حجم header المستخدم في features:
- TCP -> 20
- UDP -> 8
- غير ذلك -> 0

تستخدم في:
- `Fwd_Header_Length`
- `Bwd_Header_Length`

### الكلاسات

#### `FlowKeyV1`

Dataclass يمثل المفتاح الموحد للـ flow.

الحقول:
- `ip_version`: 4 أو 6.
- `proto`: البروتوكول، مثل TCP=6 أو UDP=17.
- `src_ip`: IP العميل/المصدر.
- `src_port`: بورت العميل غالبًا ephemeral.
- `dst_ip`: IP السيرفر/الهدف.
- `dst_port`: بورت السيرفر أو الخدمة.

مهم:
- هذا المفتاح bidirectional، يعني نفس الاتصال ذهابًا وإيابًا يدخل تحت نفس الـ flow.

#### `Flow`

يمثل flow واحد ويجمع إحصائياته.

##### `__init__(self, key, first_pkt)`

ينشئ flow جديد من أول باكيت.

يهيئ:
- timestamps أول وآخر باكيت.
- قوائم أطوال الباكيتس في الاتجاهين:
  - `fwd_lens`
  - `bwd_lens`
- timestamps في الاتجاهين:
  - `fwd_ts`
  - `bwd_ts`
- عدادات TCP flags.
- initial TCP window لكل اتجاه.
- active/idle periods.
- `dst_port` من `FlowKeyV1`.

ثم يستدعي `add_packet(first_pkt)`.

##### `add_packet(self, pkt) -> None`

تضيف باكيت داخل الـ flow.

الخطوات:
1. تقرأ timestamp والبروتوكول.
2. تحدد هل الباكيت forward أم backward عبر `_is_forward`.
3. تحسب payload length عبر `_payload_len`.
4. تضيف الطول والوقت في الاتجاه المناسب.
5. تجمع header length.
6. لو TCP:
   - تزيد عدادات flags مثل SYN و ACK و FIN.
   - تحفظ أول TCP window في forward/backward.
7. تحسب:
   - `act_data_pkt_fwd`
   - `min_seg_size_forward`
8. تحدث active/idle periods.
9. تحدث آخر وقت للـ flow.

##### `finalize(self) -> None`

تقفل آخر active period قبل استخراج features.

تستدعى عندما الـ flow ينتهي بسبب:
- FIN/RST
- timeout
- flush عند الإغلاق

##### `get_duration_ns(self) -> int`

ترجع مدة الـ flow بالنانوثانية.

##### `get_duration_seconds(self) -> float`

ترجع مدة الـ flow بالثواني.

##### `is_tcp_closed(self) -> bool`

Property ترجع `True` لو البروتوكول TCP وظهر FIN أو RST.

تستخدم في `FlowTable` لإغلاق الـ flow مبكرًا.

##### `__len__(self)`

ترجع عدد الباكيتس داخل الـ flow.

##### `__repr__(self)`

تمثيل نصي للـ flow للتشخيص والـ logs.

##### `_is_forward(self, pkt) -> bool`

تحدد اتجاه الباكيت.

Forward يعني:
- الباكيت جاية من `FlowKeyV1.src_ip/src_port`.

##### `_update_activity(self, ts) -> None`

تحدث active/idle periods.

لو الفاصل بين باكيتين أكبر من `IDLE_NS = 1 ثانية`:
- تغلق active period قديمة.
- تضيف idle period.
- تبدأ active period جديدة.

## src/flow_builder/flow_table.py

هذا الملف مسؤول عن إدارة كل الـ flows النشطة والمكتملة.

### `FlowTable`

يجمع numpy packet records في flows.

#### `__init__(inactive_timeout=10.0, active_timeout=60.0)`

يهيئ:
- `_inactive_ns`: بعد كام ثانية بدون باكيت نقفل flow.
- `_active_ns`: أقصى عمر للـ flow.
- `_flows`: dictionary للـ flows النشطة.
- `_finished`: list للـ flows المكتملة.

#### `add_packet(self, pkt) -> Optional[Flow]`

نقطة الدخول الأساسية لكل باكيت.

الخطوات:
1. يبني key باستخدام `_make_key`.
2. لو key جديد: ينشئ `Flow`.
3. لو key موجود: يضيف الباكيت للـ flow.
4. لو TCP closed: يعمل finalize.
5. لو active timeout انتهى: يعمل finalize.
6. كل ثانية تقريبًا يفحص inactive timeouts.

يرجع:
- `Flow` لو الباكيت تسببت في إغلاق flow.
- `None` لو flow ما زال نشطًا.

#### `get_finalized_flows(self) -> List[Flow]`

ترجع كل الـ flows المكتملة وتمسحها من `_finished`.

هذه هي الدالة التي يستخدمها `HIMPipeline` قبل تشغيل الموديل.

#### `flush_all(self) -> List[Flow]`

تغلق كل الـ flows النشطة بالقوة.

تستخدم عند:
- إغلاق التطبيق.
- إيقاف الـ capture.

#### `get_stats(self) -> dict`

ترجع إحصائيات بسيطة:
- عدد flows النشطة.
- عدد flows المكتملة المنتظرة.

#### `_make_key(self, pkt) -> FlowKeyV1`

تبني مفتاح bidirectional للـ flow.

المنطق:
- لو destination port يبدو server port و source port ephemeral:
  - source = client
  - destination = server
- لو source port server و destination ephemeral:
  - تعكس الاتجاه.
- لو غير واضح:
  - تستخدم fallback بترتيب endpoint أبجديًا/رقميًا.

أهمية الدالة:
- تجعل `Destination_Port` في features هو بورت الخدمة وليس مجرد البورت الأصغر.

#### `_check_timeouts(self, now_ns) -> None`

تفحص flows النشطة وتغلق التي لم تستقبل باكيت لمدة `inactive_timeout`.

#### `_finalize(self, key) -> Optional[Flow]`

تزيل flow من `_flows`، تستدعي `flow.finalize()`، ثم تضيفه إلى `_finished`.

## src/features/features.py

هذا الملف يحول `Flow` إلى 60 feature بنفس ترتيب التدريب.

### الثوابت

#### `FEATURE_COLUMNS`

قائمة أسماء الـ 60 feature بالترتيب الصحيح.

هذا الترتيب مهم جدًا:
- الموديل تدرب على نفس الأعمدة بنفس الترتيب.
- أي تغيير في الترتيب قد يجعل التنبؤ غير صحيح.

#### `N_FEATURES`

عدد الأعمدة، ويجب أن يساوي 60.

### helper functions

#### `_mean(v)`

ترجع المتوسط، أو `0.0` لو القائمة فاضية.

#### `_std(v)`

ترجع الانحراف المعياري population std، أو `0.0` لو أقل من قيمتين.

#### `_max(v)`

ترجع أكبر قيمة، أو `0.0` لو القائمة فاضية.

#### `_min(v)`

ترجع أقل قيمة، أو `0.0` لو القائمة فاضية.

#### `_sum(v)`

ترجع المجموع، أو `0.0` لو القائمة فاضية.

#### `_bin(x)`

تحول أي count إلى binary:
- لو أكبر من 0 -> 1.0
- غير ذلك -> 0.0

مهم لأن بعض flags في التدريب كانت binary وليس count.

#### `_iats_us(timestamps_ns)`

تحسب inter-arrival times بالميكروثانية.

تستخدم في:
- Flow IAT
- Fwd IAT
- Bwd IAT

#### `_period_durations_us(periods)`

تحول active/idle periods من nanoseconds إلى microseconds.

### `FeatureBuilder`

#### `build_features(flow: Flow) -> np.ndarray`

الدالة الأهم في الملف.

تأخذ `Flow` وتخرج numpy array شكلها `(60,)`.

تحسب:
- عدد باكيتس forward/backward.
- مجموع أطوال الباكيتس.
- max/min/mean/std لأطوال الباكيتس.
- IAT statistics.
- packets per second.
- TCP flags.
- down/up ratio.
- average packet size.
- initial TCP window.
- active/idle stats.

في النهاية:
- تتأكد أن عدد القيم 60.
- تحول NaN/Inf إلى 0.

#### `build_features_dict(flow: Flow) -> Dict[str, float]`

نفس `build_features` لكن ترجع dictionary:

```text
feature_name -> value
```

مفيدة في debug والطباعة.

### module functions

#### `build_feature_batch(flows: List[Flow])`

تحول list من flows إلى:
- `X`: matrix شكلها `(n, 60)`.
- `meta`: metadata لكل flow.

لو القائمة فارغة:
- ترجع matrix فارغة shape `(0, 60)` و list فاضية.

#### `_make_meta(flow: Flow)`

تبني معلومات وصفية عن الـ flow:
- flow_key
- src/dst ip/port
- proto
- start/end timestamps
- عدد الباكيتس

هذه المعلومات لا تدخل الموديل، لكنها تستخدم في logs و block rules.

## src/features/normalization.py

هذا الملف يطبق normalization على features قبل دخولها للموديل.

### الثوابت

#### `SCALER_PATH`

مسار ملف:

```text
src/features/scaler_Normalization.pkl
```

### الدوال

#### `load_scaler(path=SCALER_PATH)`

تحمل الـ scaler من pickle.

مميزاتها:
- عليها `@lru_cache(maxsize=1)`، يعني تتحمل مرة واحدة فقط.
- تتأكد أن الملف موجود.
- تتأكد أن الكائن فيه `transform`.
- تتأكد أن الـ scaler متدرب على 60 feature.

#### `_as_2d_features(features)`

تجهز input للـ scaler.

تقبل:
- vector واحد `(60,)`
- batch `(n, 60)`

وتحول:
- `(60,)` إلى `(1, 60)` مؤقتًا.
- تنظف NaN/Inf.

وترجع:
- array 2D.
- flag يقول هل input الأصلي كان 1D.

#### `normalize_features(features, scaler_path=SCALER_PATH)`

الدالة الأساسية للنورمليزيشن.

الخطوات:
1. تجهز features عبر `_as_2d_features`.
2. تحمل scaler.
3. لو الـ scaler متدرب بأسماء features، تحاول بناء pandas DataFrame بنفس `FEATURE_COLUMNS`.
4. تستدعي `scaler.transform`.
5. تحول الناتج إلى `float32`.
6. ترجع نفس dimensionality:
   - input `(60,)` -> output `(60,)`
   - input `(n,60)` -> output `(n,60)`

#### `normalize_flow(flow)`

تستخرج features من flow واحد ثم تعمل normalization.

#### `normalize_flows(flows)`

تستخرج features من list flows ثم تعمل normalization.

لو القائمة فاضية:
- ترجع array فارغة shape `(0,60)`.

## src/models/xgboost/xgb_model.py

هذا الملف هو wrapper حول موديل XGBoost.

### الثوابت

#### `LABEL_MAP`

تحويل class id إلى اسم الهجوم:
- `0`: BENIGN
- `1`: DoS_Hulk
- ...
- `14`: Heartbleed

#### `BLOCK_CLASSES`

كل الكلاسات التي تعتبر attack.

هي كل `LABEL_MAP` ما عدا `0`.

#### `TTL_MAP`

مدة block rule لكل attack class بالميلي ثانية.

مثال:
- DDoS -> 60000 ms
- FTP/SSH Patator -> 600000 ms

#### `DEFAULT_TTL_MS`

القيمة الافتراضية للـ TTL لو class غير موجود في `TTL_MAP`.

#### `CONFIDENCE_THRESHOLD`

threshold أساسي داخل XGBModel = `0.80`.

ملاحظة:
- `HIMPipeline` يطبق thresholds إضافية وأقوى بعد ذلك.

### الكلاسات

#### `BlockRuleV1`

يمثل rule مقترحة للحجب.

الحقول:
- `ip_version`
- `proto`
- `src_ip`
- `dst_ip`
- `src_port`
- `dst_port`
- `direction_policy`
- `action`
- `ttl_ms`
- `reason`
- `reason_code`

##### `to_kp_rule(self)`

تحول rule من شكل Python/HIM إلى الشكل الذي يفهمه `kernel_panel`.

الفرق:
- هنا IPs strings.
- kernel يحتاج IPs bytes.

##### `from_key(key, cid, ttl, label)`

تنشئ `BlockRuleV1` من `FlowKeyV1` ونتيجة الموديل.

تحفظ أيضًا:
- `r._flow_key = key`

حتى يستخدمها `HIMPipeline` في الربط بين prediction و rule.

#### `PredictionResult`

Dataclass لنتيجة flow واحد.

الحقول:
- `meta`: معلومات flow.
- `class_id`: رقم الكلاس.
- `label`: اسم الهجوم.
- `confidence`: ثقة الموديل.
- `is_attack`: هل النتيجة attack بعد threshold الأساسي.

#### `XGBModel`

Wrapper للموديل.

##### `__init__(model_path)`

يحمل الموديل من المسار، ثم يتحقق منه.

##### `_load(path)`

تستخدم `joblib.load` لتحميل `.pkl`.

لو فشل التحميل:
- ترمي `RuntimeError` برسالة واضحة.

##### `_verify(self)`

تتأكد أن الموديل فيه `predict_proba`.

وتحذر لو عدد الكلاسات في الموديل مختلف عن `LABEL_MAP`.

##### `predict_proba(self, X)`

تعمل:
1. `normalize_features(X)`
2. تحول إلى `float32`
3. تستدعي `self.model.predict_proba`
4. ترجع probabilities

هذه هي النقطة التي تضمن أن أي features تدخل للموديل يتم عمل normalization لها أولًا.

##### `predict(self, X)`

تستدعي `predict_proba` ثم:
- تختار أعلى probability بـ `argmax`.
- ترجع:
  - class ids
  - confidences

##### `get_label(self, cid)`

ترجع اسم الكلاس.

الأولوية:
1. `LABEL_MAP`
2. fallback إلى `model.classes_` لو كانت أسماء نصية.
3. `UNKNOWN_{cid}` لو غير معروف.

##### `run_inference(self, flows)`

تشغل inference كامل على list flows.

الخطوات:
1. لو القائمة فاضية ترجع قوائم فاضية.
2. تستخرج `X` و `meta_list` عبر `build_feature_batch`.
3. تنظف NaN/Inf.
4. تستدعي `predict(X)`.
5. لكل flow:
   - تجيب label.
   - تحدد `is_attack` بناءً على `CONFIDENCE_THRESHOLD`.
   - تنشئ `PredictionResult`.
   - لو attack، تنشئ `BlockRuleV1`.

ترجع:
- list predictions.
- list block_rules.

## src/models/neural_network/dnn_model.py

الملف موجود لكنه فارغ حاليًا.

لا يدخل في المسار الحالي للتطبيق.

المسار المستخدم فعليًا هو:

```text
src/models/xgboost/xgb_model.py
```

## src/him_pipeline.py

هذا هو منسق المسار كله.

هو الذي يستقبل batch packets من الـ GUI/backend، يجمع flows، يشغل الموديل، ثم يطبق filters إضافية.

### الدوال والثوابت

#### `_CONFIDENCE_THRESHOLD_MAP`

threshold مخصص لكل class.

أعلى من threshold الأساسي في `XGBModel`.

أمثلة:
- FTP-Patator -> 0.95
- SSH-Patator -> 0.95
- DDoS -> 0.85
- DoS_Hulk -> 0.90

#### `_DEFAULT_THRESHOLD`

لو class غير موجود في map، يستخدم `0.85`.

#### `_TRUSTED_SRC_PORTS`

بورتات تعتبر غالبًا responses من سيرفرات موثوقة:

```text
80, 443, 8080, 8443
```

#### `_TRUSTED_PORT_THRESHOLD`

threshold أعلى = `0.98`.

#### `_get_threshold(cid, src_port)`

ترجع threshold المناسب.

لو class هو FTP/SSH Patator و source port من trusted ports:
- تستخدم `0.98`.

غير ذلك:
- تستخدم threshold الخاص بالكلاس أو default.

### `PipelineResult`

Dataclass يمثل نتيجة معالجة batch.

الحقول:
- `finished_flows`: flows التي اكتملت.
- `predictions`: نتائج الموديل.
- `block_rules`: rules التي اجتازت filters النهائية.
- `packets_in_batch`: عدد باكيتس batch.
- `attacks_detected`: عدد الهجمات التي ستظهر/تتحجب.
- `flows_active`: عدد flows النشطة.

### `HIMPipeline`

الكلاس الأساسي.

#### `__init__(model_path, inactive_timeout, active_timeout, ai_interval_s, dedup_ttl)`

ينشئ:
- `FlowTable`
- `XGBModel`
- interval لتشغيل AI كل كام ثانية.
- dedup cache.
- counters للواجهة.

#### `process_batch(self, batch) -> PipelineResult`

نقطة الدخول الأساسية من GUI/backend.

الخطوات:
1. لو batch فاضي ترجع نتيجة فارغة مع عدد flows النشطة.
2. تضيف كل packet إلى `FlowTable`.
3. تحدث عدد flows النشطة.
4. كل `ai_interval_s` تشغل `_run_ai`.
5. ترجع `PipelineResult`.

#### `flush(self) -> PipelineResult`

تجبر كل flows النشطة أن تنتهي وتشغل AI عليها.

مفيدة عند الإغلاق أو إيقاف capture.

#### `stats(self) -> dict`

Property ترجع counters للواجهة:
- total packets
- total flows
- total attacks
- total rules sent
- active flows

#### `_dedup_key(rule) -> str`

تبني key يستخدم في deduplication:

```text
src_ip:src_port-dst_ip:dst_port
```

#### `_cleanup_dedup_cache(self)`

تمسح entries القديمة من dedup cache بعد انتهاء `dedup_ttl`.

تحمي من memory leak.

#### `_run_ai(self, result) -> None`

تشغل الموديل على flows المكتملة وتطبق filters النهائية.

الخطوات:
1. تنظف dedup cache.
2. تسحب flows المكتملة من `FlowTable`.
3. لو لا يوجد flows، ترجع.
4. تشغل:
   - `self.model.run_inference(finished)`
5. تحفظ predictions.
6. تبني map يربط `flow_key` بالـ prediction.
7. تمر على raw block rules:
   - تطبق per-class threshold.
   - تطبق trusted source port threshold.
   - تطبق dedup.
8. أي rule تنجح تدخل `result.block_rules`.
9. تحدث counters.
10. تكتب logs للهجمات أو suppressed results.

## الفرق بين XGBModel و HIMPipeline في قرار الحجب

`XGBModel`:
- يقرر attack بناءً على threshold أساسي `0.80`.
- يخرج raw block rules.

`HIMPipeline`:
- يراجع raw block rules.
- يطبق thresholds أقوى.
- يمنع التكرار.
- يمنع بعض false positives من source ports موثوقة.

إذن القرار النهائي الأقرب للواقع يأتي من `HIMPipeline`.

## أين يحصل normalization؟

النورمليزيشن يحصل داخل:

```text
XGBModel.predict_proba
```

أي `X` قبل الموديل يمر على:

```python
X_norm = normalize_features(X)
```

ثم يدخل:

```python
self.model.predict_proba(X_norm.astype(np.float32))
```

## ماذا يحدث عندما الموديل يكتشف attack؟

1. `XGBModel.run_inference` ينشئ `PredictionResult`.
2. لو class ليس BENIGN والثقة >= 0.80، ينشئ `BlockRuleV1`.
3. `HIMPipeline._run_ai` يطبق filters إضافية.
4. لو rule نجحت:
   - تدخل `result.block_rules`.
5. في GUI/backend:
   - يظهر alert للمستخدم.
   - لو المستخدم اختار BLOCK، يتم إرسال rule إلى kernel.

## أهم الجمل التي تقولها في المناقشة

- `FlowTable` يحول الباكيتس الخام إلى flows ثنائية الاتجاه.
- `Flow` يخزن الإحصائيات الخام مثل timestamps, lengths, flags, windows.
- `FeatureBuilder` يحول flow إلى 60 feature بنفس ترتيب تدريب CIC-IDS.
- `normalization.py` يحمل MinMaxScaler ويطبق normalization قبل الموديل.
- `XGBModel` يشغل XGBoost ويرجع prediction و confidence و block rule مبدئية.
- `HIMPipeline` هو orchestrator الذي يجمع كل شيء ويطبق thresholds و deduplication قبل إرسال النتيجة للواجهة أو kernel.
