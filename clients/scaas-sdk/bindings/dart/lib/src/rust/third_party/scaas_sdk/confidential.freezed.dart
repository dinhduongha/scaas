// GENERATED CODE - DO NOT MODIFY BY HAND
// coverage:ignore-file
// ignore_for_file: type=lint, type=warning, deprecated_member_use, deprecated_member_use_from_same_package
// ignore_for_file: unused_element, deprecated_member_use, deprecated_member_use_from_same_package, use_function_type_syntax_for_parameters, unnecessary_const, avoid_init_to_null, invalid_override_different_default_values_named, prefer_expression_function_bodies, annotate_overrides, invalid_annotation_target, unnecessary_question_mark

part of 'confidential.dart';

// **************************************************************************
// FreezedGenerator
// **************************************************************************

// GENERATED CODE - DO NOT MODIFY BY HAND
// dart format off
T _$identity<T>(T value) => value;
/// @nodoc
mixin _$InvoiceCarrier {





@override
bool operator ==(Object other) {
    return identical(this, other) || (other.runtimeType == runtimeType&&other is InvoiceCarrier);
}


@override
int get hashCode => runtimeType.hashCode;

@override
String toString() {
    return 'InvoiceCarrier()';
}


}

/// @nodoc
class $InvoiceCarrierCopyWith<$Res>  {
$InvoiceCarrierCopyWith(InvoiceCarrier _, $Res Function(InvoiceCarrier) __);
}


/// Adds pattern-matching-related methods to [InvoiceCarrier].
extension InvoiceCarrierPatterns on InvoiceCarrier {
/// A variant of `map` that fallback to returning `orElse`.
///
/// It is equivalent to doing:
/// ```dart
/// switch (sealedClass) {
///   case final Subclass value:
///     return ...;
///   case _:
///     return orElse();
/// }
/// ```

@optionalTypeArgs TResult maybeMap<TResult extends Object?>({TResult Function( InvoiceCarrier_Text value)?  text,TResult Function( InvoiceCarrier_File value)?  file,TResult Function( InvoiceCarrier_Chat value)?  chat,required TResult orElse(),}){
final _that = this;
switch (_that) {
case InvoiceCarrier_Text() when text != null:
return text(_that);case InvoiceCarrier_File() when file != null:
return file(_that);case InvoiceCarrier_Chat() when chat != null:
return chat(_that);case _:
  return orElse();

}
}
/// A `switch`-like method, using callbacks.
///
/// Callbacks receives the raw object, upcasted.
/// It is equivalent to doing:
/// ```dart
/// switch (sealedClass) {
///   case final Subclass value:
///     return ...;
///   case final Subclass2 value:
///     return ...;
/// }
/// ```

@optionalTypeArgs TResult map<TResult extends Object?>({required TResult Function( InvoiceCarrier_Text value)  text,required TResult Function( InvoiceCarrier_File value)  file,required TResult Function( InvoiceCarrier_Chat value)  chat,}){
final _that = this;
switch (_that) {
case InvoiceCarrier_Text():
return text(_that);case InvoiceCarrier_File():
return file(_that);case InvoiceCarrier_Chat():
return chat(_that);}
}
/// A variant of `map` that fallback to returning `null`.
///
/// It is equivalent to doing:
/// ```dart
/// switch (sealedClass) {
///   case final Subclass value:
///     return ...;
///   case _:
///     return null;
/// }
/// ```

@optionalTypeArgs TResult? mapOrNull<TResult extends Object?>({TResult? Function( InvoiceCarrier_Text value)?  text,TResult? Function( InvoiceCarrier_File value)?  file,TResult? Function( InvoiceCarrier_Chat value)?  chat,}){
final _that = this;
switch (_that) {
case InvoiceCarrier_Text() when text != null:
return text(_that);case InvoiceCarrier_File() when file != null:
return file(_that);case InvoiceCarrier_Chat() when chat != null:
return chat(_that);case _:
  return null;

}
}
/// A variant of `when` that fallback to an `orElse` callback.
///
/// It is equivalent to doing:
/// ```dart
/// switch (sealedClass) {
///   case Subclass(:final field):
///     return ...;
///   case _:
///     return orElse();
/// }
/// ```

@optionalTypeArgs TResult maybeWhen<TResult extends Object?>({TResult Function( String text)?  text,TResult Function( String text)?  file,TResult Function( List<String> parts)?  chat,required TResult orElse(),}) {final _that = this;
switch (_that) {
case InvoiceCarrier_Text() when text != null:
return text(_that.text);case InvoiceCarrier_File() when file != null:
return file(_that.text);case InvoiceCarrier_Chat() when chat != null:
return chat(_that.parts);case _:
  return orElse();

}
}
/// A `switch`-like method, using callbacks.
///
/// As opposed to `map`, this offers destructuring.
/// It is equivalent to doing:
/// ```dart
/// switch (sealedClass) {
///   case Subclass(:final field):
///     return ...;
///   case Subclass2(:final field2):
///     return ...;
/// }
/// ```

@optionalTypeArgs TResult when<TResult extends Object?>({required TResult Function( String text)  text,required TResult Function( String text)  file,required TResult Function( List<String> parts)  chat,}) {final _that = this;
switch (_that) {
case InvoiceCarrier_Text():
return text(_that.text);case InvoiceCarrier_File():
return file(_that.text);case InvoiceCarrier_Chat():
return chat(_that.parts);}
}
/// A variant of `when` that fallback to returning `null`
///
/// It is equivalent to doing:
/// ```dart
/// switch (sealedClass) {
///   case Subclass(:final field):
///     return ...;
///   case _:
///     return null;
/// }
/// ```

@optionalTypeArgs TResult? whenOrNull<TResult extends Object?>({TResult? Function( String text)?  text,TResult? Function( String text)?  file,TResult? Function( List<String> parts)?  chat,}) {final _that = this;
switch (_that) {
case InvoiceCarrier_Text() when text != null:
return text(_that.text);case InvoiceCarrier_File() when file != null:
return file(_that.text);case InvoiceCarrier_Chat() when chat != null:
return chat(_that.parts);case _:
  return null;

}
}

}

/// @nodoc


class InvoiceCarrier_Text extends InvoiceCarrier {
  const InvoiceCarrier_Text({required this.text}): super._();
  

 final  String text;

/// Create a copy of InvoiceCarrier
/// with the given fields replaced by the non-null parameter values.
@JsonKey(includeFromJson: false, includeToJson: false)
@pragma('vm:prefer-inline')
$InvoiceCarrier_TextCopyWith<InvoiceCarrier_Text> get copyWith => _$InvoiceCarrier_TextCopyWithImpl<InvoiceCarrier_Text>(this, _$identity);



@override
bool operator ==(Object other) {
    return identical(this, other) || (other.runtimeType == runtimeType&&other is InvoiceCarrier_Text&&(identical(other.text, text) || other.text == text));
}


@override
int get hashCode {
    return Object.hash(runtimeType,text);
}

@override
String toString() {
    return 'InvoiceCarrier.text(text: $text)';
}


}

/// @nodoc
abstract mixin class $InvoiceCarrier_TextCopyWith<$Res> implements $InvoiceCarrierCopyWith<$Res> {
  factory $InvoiceCarrier_TextCopyWith(InvoiceCarrier_Text value, $Res Function(InvoiceCarrier_Text) _then) = _$InvoiceCarrier_TextCopyWithImpl;
@useResult
$Res call({
 String text
});




}
/// @nodoc
class _$InvoiceCarrier_TextCopyWithImpl<$Res>
    implements $InvoiceCarrier_TextCopyWith<$Res> {
  _$InvoiceCarrier_TextCopyWithImpl(this._self, this._then);

  final InvoiceCarrier_Text _self;
  final $Res Function(InvoiceCarrier_Text) _then;

/// Create a copy of InvoiceCarrier
/// with the given fields replaced by the non-null parameter values.
@pragma('vm:prefer-inline') $Res call({Object? text = null,}) {
  return _then(InvoiceCarrier_Text(
text: null == text ? _self.text : text // ignore: cast_nullable_to_non_nullable
as String,
  ));
}


}

/// @nodoc


class InvoiceCarrier_File extends InvoiceCarrier {
  const InvoiceCarrier_File({required this.text}): super._();
  

 final  String text;

/// Create a copy of InvoiceCarrier
/// with the given fields replaced by the non-null parameter values.
@JsonKey(includeFromJson: false, includeToJson: false)
@pragma('vm:prefer-inline')
$InvoiceCarrier_FileCopyWith<InvoiceCarrier_File> get copyWith => _$InvoiceCarrier_FileCopyWithImpl<InvoiceCarrier_File>(this, _$identity);



@override
bool operator ==(Object other) {
    return identical(this, other) || (other.runtimeType == runtimeType&&other is InvoiceCarrier_File&&(identical(other.text, text) || other.text == text));
}


@override
int get hashCode {
    return Object.hash(runtimeType,text);
}

@override
String toString() {
    return 'InvoiceCarrier.file(text: $text)';
}


}

/// @nodoc
abstract mixin class $InvoiceCarrier_FileCopyWith<$Res> implements $InvoiceCarrierCopyWith<$Res> {
  factory $InvoiceCarrier_FileCopyWith(InvoiceCarrier_File value, $Res Function(InvoiceCarrier_File) _then) = _$InvoiceCarrier_FileCopyWithImpl;
@useResult
$Res call({
 String text
});




}
/// @nodoc
class _$InvoiceCarrier_FileCopyWithImpl<$Res>
    implements $InvoiceCarrier_FileCopyWith<$Res> {
  _$InvoiceCarrier_FileCopyWithImpl(this._self, this._then);

  final InvoiceCarrier_File _self;
  final $Res Function(InvoiceCarrier_File) _then;

/// Create a copy of InvoiceCarrier
/// with the given fields replaced by the non-null parameter values.
@pragma('vm:prefer-inline') $Res call({Object? text = null,}) {
  return _then(InvoiceCarrier_File(
text: null == text ? _self.text : text // ignore: cast_nullable_to_non_nullable
as String,
  ));
}


}

/// @nodoc


class InvoiceCarrier_Chat extends InvoiceCarrier {
  const InvoiceCarrier_Chat({required  List<String> parts}): _parts = parts,super._();
  

 final  List<String> _parts;
 List<String> get parts {
  if (_parts is EqualUnmodifiableListView) return _parts;
  // ignore: implicit_dynamic_type
  return EqualUnmodifiableListView(_parts);
}


/// Create a copy of InvoiceCarrier
/// with the given fields replaced by the non-null parameter values.
@JsonKey(includeFromJson: false, includeToJson: false)
@pragma('vm:prefer-inline')
$InvoiceCarrier_ChatCopyWith<InvoiceCarrier_Chat> get copyWith => _$InvoiceCarrier_ChatCopyWithImpl<InvoiceCarrier_Chat>(this, _$identity);



@override
bool operator ==(Object other) {
    return identical(this, other) || (other.runtimeType == runtimeType&&other is InvoiceCarrier_Chat&&const DeepCollectionEquality().equals(other.parts, _parts));
}


@override
int get hashCode {
    return Object.hash(runtimeType,const DeepCollectionEquality().hash(_parts));
}

@override
String toString() {
    return 'InvoiceCarrier.chat(parts: $parts)';
}


}

/// @nodoc
abstract mixin class $InvoiceCarrier_ChatCopyWith<$Res> implements $InvoiceCarrierCopyWith<$Res> {
  factory $InvoiceCarrier_ChatCopyWith(InvoiceCarrier_Chat value, $Res Function(InvoiceCarrier_Chat) _then) = _$InvoiceCarrier_ChatCopyWithImpl;
@useResult
$Res call({
 List<String> parts
});




}
/// @nodoc
class _$InvoiceCarrier_ChatCopyWithImpl<$Res>
    implements $InvoiceCarrier_ChatCopyWith<$Res> {
  _$InvoiceCarrier_ChatCopyWithImpl(this._self, this._then);

  final InvoiceCarrier_Chat _self;
  final $Res Function(InvoiceCarrier_Chat) _then;

/// Create a copy of InvoiceCarrier
/// with the given fields replaced by the non-null parameter values.
@pragma('vm:prefer-inline') $Res call({Object? parts = null,}) {
  return _then(InvoiceCarrier_Chat(
parts: null == parts ? _self._parts : parts // ignore: cast_nullable_to_non_nullable
as List<String>,
  ));
}


}

/// @nodoc
mixin _$InvoiceSigner {





@override
bool operator ==(Object other) {
    return identical(this, other) || (other.runtimeType == runtimeType&&other is InvoiceSigner);
}


@override
int get hashCode => runtimeType.hashCode;

@override
String toString() {
    return 'InvoiceSigner()';
}


}

/// @nodoc
class $InvoiceSignerCopyWith<$Res>  {
$InvoiceSignerCopyWith(InvoiceSigner _, $Res Function(InvoiceSigner) __);
}


/// Adds pattern-matching-related methods to [InvoiceSigner].
extension InvoiceSignerPatterns on InvoiceSigner {
/// A variant of `map` that fallback to returning `orElse`.
///
/// It is equivalent to doing:
/// ```dart
/// switch (sealedClass) {
///   case final Subclass value:
///     return ...;
///   case _:
///     return orElse();
/// }
/// ```

@optionalTypeArgs TResult maybeMap<TResult extends Object?>({TResult Function( InvoiceSigner_Zether value)?  zether,TResult Function( InvoiceSigner_Holder value)?  holder,required TResult orElse(),}){
final _that = this;
switch (_that) {
case InvoiceSigner_Zether() when zether != null:
return zether(_that);case InvoiceSigner_Holder() when holder != null:
return holder(_that);case _:
  return orElse();

}
}
/// A `switch`-like method, using callbacks.
///
/// Callbacks receives the raw object, upcasted.
/// It is equivalent to doing:
/// ```dart
/// switch (sealedClass) {
///   case final Subclass value:
///     return ...;
///   case final Subclass2 value:
///     return ...;
/// }
/// ```

@optionalTypeArgs TResult map<TResult extends Object?>({required TResult Function( InvoiceSigner_Zether value)  zether,required TResult Function( InvoiceSigner_Holder value)  holder,}){
final _that = this;
switch (_that) {
case InvoiceSigner_Zether():
return zether(_that);case InvoiceSigner_Holder():
return holder(_that);}
}
/// A variant of `map` that fallback to returning `null`.
///
/// It is equivalent to doing:
/// ```dart
/// switch (sealedClass) {
///   case final Subclass value:
///     return ...;
///   case _:
///     return null;
/// }
/// ```

@optionalTypeArgs TResult? mapOrNull<TResult extends Object?>({TResult? Function( InvoiceSigner_Zether value)?  zether,TResult? Function( InvoiceSigner_Holder value)?  holder,}){
final _that = this;
switch (_that) {
case InvoiceSigner_Zether() when zether != null:
return zether(_that);case InvoiceSigner_Holder() when holder != null:
return holder(_that);case _:
  return null;

}
}
/// A variant of `when` that fallback to an `orElse` callback.
///
/// It is equivalent to doing:
/// ```dart
/// switch (sealedClass) {
///   case Subclass(:final field):
///     return ...;
///   case _:
///     return orElse();
/// }
/// ```

@optionalTypeArgs TResult maybeWhen<TResult extends Object?>({TResult Function( String seed,  int account)?  zether,TResult Function( KeyRef key)?  holder,required TResult orElse(),}) {final _that = this;
switch (_that) {
case InvoiceSigner_Zether() when zether != null:
return zether(_that.seed,_that.account);case InvoiceSigner_Holder() when holder != null:
return holder(_that.key);case _:
  return orElse();

}
}
/// A `switch`-like method, using callbacks.
///
/// As opposed to `map`, this offers destructuring.
/// It is equivalent to doing:
/// ```dart
/// switch (sealedClass) {
///   case Subclass(:final field):
///     return ...;
///   case Subclass2(:final field2):
///     return ...;
/// }
/// ```

@optionalTypeArgs TResult when<TResult extends Object?>({required TResult Function( String seed,  int account)  zether,required TResult Function( KeyRef key)  holder,}) {final _that = this;
switch (_that) {
case InvoiceSigner_Zether():
return zether(_that.seed,_that.account);case InvoiceSigner_Holder():
return holder(_that.key);}
}
/// A variant of `when` that fallback to returning `null`
///
/// It is equivalent to doing:
/// ```dart
/// switch (sealedClass) {
///   case Subclass(:final field):
///     return ...;
///   case _:
///     return null;
/// }
/// ```

@optionalTypeArgs TResult? whenOrNull<TResult extends Object?>({TResult? Function( String seed,  int account)?  zether,TResult? Function( KeyRef key)?  holder,}) {final _that = this;
switch (_that) {
case InvoiceSigner_Zether() when zether != null:
return zether(_that.seed,_that.account);case InvoiceSigner_Holder() when holder != null:
return holder(_that.key);case _:
  return null;

}
}

}

/// @nodoc


class InvoiceSigner_Zether extends InvoiceSigner {
  const InvoiceSigner_Zether({required this.seed, required this.account}): super._();
  

 final  String seed;
 final  int account;

/// Create a copy of InvoiceSigner
/// with the given fields replaced by the non-null parameter values.
@JsonKey(includeFromJson: false, includeToJson: false)
@pragma('vm:prefer-inline')
$InvoiceSigner_ZetherCopyWith<InvoiceSigner_Zether> get copyWith => _$InvoiceSigner_ZetherCopyWithImpl<InvoiceSigner_Zether>(this, _$identity);



@override
bool operator ==(Object other) {
    return identical(this, other) || (other.runtimeType == runtimeType&&other is InvoiceSigner_Zether&&(identical(other.seed, seed) || other.seed == seed)&&(identical(other.account, account) || other.account == account));
}


@override
int get hashCode {
    return Object.hash(runtimeType,seed,account);
}

@override
String toString() {
    return 'InvoiceSigner.zether(seed: $seed, account: $account)';
}


}

/// @nodoc
abstract mixin class $InvoiceSigner_ZetherCopyWith<$Res> implements $InvoiceSignerCopyWith<$Res> {
  factory $InvoiceSigner_ZetherCopyWith(InvoiceSigner_Zether value, $Res Function(InvoiceSigner_Zether) _then) = _$InvoiceSigner_ZetherCopyWithImpl;
@useResult
$Res call({
 String seed, int account
});




}
/// @nodoc
class _$InvoiceSigner_ZetherCopyWithImpl<$Res>
    implements $InvoiceSigner_ZetherCopyWith<$Res> {
  _$InvoiceSigner_ZetherCopyWithImpl(this._self, this._then);

  final InvoiceSigner_Zether _self;
  final $Res Function(InvoiceSigner_Zether) _then;

/// Create a copy of InvoiceSigner
/// with the given fields replaced by the non-null parameter values.
@pragma('vm:prefer-inline') $Res call({Object? seed = null,Object? account = null,}) {
  return _then(InvoiceSigner_Zether(
seed: null == seed ? _self.seed : seed // ignore: cast_nullable_to_non_nullable
as String,account: null == account ? _self.account : account // ignore: cast_nullable_to_non_nullable
as int,
  ));
}


}

/// @nodoc


class InvoiceSigner_Holder extends InvoiceSigner {
  const InvoiceSigner_Holder({required this.key}): super._();
  

 final  KeyRef key;

/// Create a copy of InvoiceSigner
/// with the given fields replaced by the non-null parameter values.
@JsonKey(includeFromJson: false, includeToJson: false)
@pragma('vm:prefer-inline')
$InvoiceSigner_HolderCopyWith<InvoiceSigner_Holder> get copyWith => _$InvoiceSigner_HolderCopyWithImpl<InvoiceSigner_Holder>(this, _$identity);



@override
bool operator ==(Object other) {
    return identical(this, other) || (other.runtimeType == runtimeType&&other is InvoiceSigner_Holder&&(identical(other.key, key) || other.key == key));
}


@override
int get hashCode {
    return Object.hash(runtimeType,key);
}

@override
String toString() {
    return 'InvoiceSigner.holder(key: $key)';
}


}

/// @nodoc
abstract mixin class $InvoiceSigner_HolderCopyWith<$Res> implements $InvoiceSignerCopyWith<$Res> {
  factory $InvoiceSigner_HolderCopyWith(InvoiceSigner_Holder value, $Res Function(InvoiceSigner_Holder) _then) = _$InvoiceSigner_HolderCopyWithImpl;
@useResult
$Res call({
 KeyRef key
});


$KeyRefCopyWith<$Res> get key;

}
/// @nodoc
class _$InvoiceSigner_HolderCopyWithImpl<$Res>
    implements $InvoiceSigner_HolderCopyWith<$Res> {
  _$InvoiceSigner_HolderCopyWithImpl(this._self, this._then);

  final InvoiceSigner_Holder _self;
  final $Res Function(InvoiceSigner_Holder) _then;

/// Create a copy of InvoiceSigner
/// with the given fields replaced by the non-null parameter values.
@pragma('vm:prefer-inline') $Res call({Object? key = null,}) {
  return _then(InvoiceSigner_Holder(
key: null == key ? _self.key : key // ignore: cast_nullable_to_non_nullable
as KeyRef,
  ));
}

/// Create a copy of InvoiceSigner
/// with the given fields replaced by the non-null parameter values.
@override
@pragma('vm:prefer-inline')
$KeyRefCopyWith<$Res> get key {
  
  return $KeyRefCopyWith<$Res>(_self.key, (value) {
    return _then(_self.copyWith(key: value));
  });
}
}

/// @nodoc
mixin _$PqzAnonAmount {





@override
bool operator ==(Object other) {
    return identical(this, other) || (other.runtimeType == runtimeType&&other is PqzAnonAmount);
}


@override
int get hashCode => runtimeType.hashCode;

@override
String toString() {
    return 'PqzAnonAmount()';
}


}

/// @nodoc
class $PqzAnonAmountCopyWith<$Res>  {
$PqzAnonAmountCopyWith(PqzAnonAmount _, $Res Function(PqzAnonAmount) __);
}


/// Adds pattern-matching-related methods to [PqzAnonAmount].
extension PqzAnonAmountPatterns on PqzAnonAmount {
/// A variant of `map` that fallback to returning `orElse`.
///
/// It is equivalent to doing:
/// ```dart
/// switch (sealedClass) {
///   case final Subclass value:
///     return ...;
///   case _:
///     return orElse();
/// }
/// ```

@optionalTypeArgs TResult maybeMap<TResult extends Object?>({TResult Function( PqzAnonAmount_Value value)?  value,TResult Function( PqzAnonAmount_Unknown value)?  unknown,TResult Function( PqzAnonAmount_Unverified value)?  unverified,required TResult orElse(),}){
final _that = this;
switch (_that) {
case PqzAnonAmount_Value() when value != null:
return value(_that);case PqzAnonAmount_Unknown() when unknown != null:
return unknown(_that);case PqzAnonAmount_Unverified() when unverified != null:
return unverified(_that);case _:
  return orElse();

}
}
/// A `switch`-like method, using callbacks.
///
/// Callbacks receives the raw object, upcasted.
/// It is equivalent to doing:
/// ```dart
/// switch (sealedClass) {
///   case final Subclass value:
///     return ...;
///   case final Subclass2 value:
///     return ...;
/// }
/// ```

@optionalTypeArgs TResult map<TResult extends Object?>({required TResult Function( PqzAnonAmount_Value value)  value,required TResult Function( PqzAnonAmount_Unknown value)  unknown,required TResult Function( PqzAnonAmount_Unverified value)  unverified,}){
final _that = this;
switch (_that) {
case PqzAnonAmount_Value():
return value(_that);case PqzAnonAmount_Unknown():
return unknown(_that);case PqzAnonAmount_Unverified():
return unverified(_that);}
}
/// A variant of `map` that fallback to returning `null`.
///
/// It is equivalent to doing:
/// ```dart
/// switch (sealedClass) {
///   case final Subclass value:
///     return ...;
///   case _:
///     return null;
/// }
/// ```

@optionalTypeArgs TResult? mapOrNull<TResult extends Object?>({TResult? Function( PqzAnonAmount_Value value)?  value,TResult? Function( PqzAnonAmount_Unknown value)?  unknown,TResult? Function( PqzAnonAmount_Unverified value)?  unverified,}){
final _that = this;
switch (_that) {
case PqzAnonAmount_Value() when value != null:
return value(_that);case PqzAnonAmount_Unknown() when unknown != null:
return unknown(_that);case PqzAnonAmount_Unverified() when unverified != null:
return unverified(_that);case _:
  return null;

}
}
/// A variant of `when` that fallback to an `orElse` callback.
///
/// It is equivalent to doing:
/// ```dart
/// switch (sealedClass) {
///   case Subclass(:final field):
///     return ...;
///   case _:
///     return orElse();
/// }
/// ```

@optionalTypeArgs TResult maybeWhen<TResult extends Object?>({TResult Function( String amount)?  value,TResult Function()?  unknown,TResult Function( String amount)?  unverified,required TResult orElse(),}) {final _that = this;
switch (_that) {
case PqzAnonAmount_Value() when value != null:
return value(_that.amount);case PqzAnonAmount_Unknown() when unknown != null:
return unknown();case PqzAnonAmount_Unverified() when unverified != null:
return unverified(_that.amount);case _:
  return orElse();

}
}
/// A `switch`-like method, using callbacks.
///
/// As opposed to `map`, this offers destructuring.
/// It is equivalent to doing:
/// ```dart
/// switch (sealedClass) {
///   case Subclass(:final field):
///     return ...;
///   case Subclass2(:final field2):
///     return ...;
/// }
/// ```

@optionalTypeArgs TResult when<TResult extends Object?>({required TResult Function( String amount)  value,required TResult Function()  unknown,required TResult Function( String amount)  unverified,}) {final _that = this;
switch (_that) {
case PqzAnonAmount_Value():
return value(_that.amount);case PqzAnonAmount_Unknown():
return unknown();case PqzAnonAmount_Unverified():
return unverified(_that.amount);}
}
/// A variant of `when` that fallback to returning `null`
///
/// It is equivalent to doing:
/// ```dart
/// switch (sealedClass) {
///   case Subclass(:final field):
///     return ...;
///   case _:
///     return null;
/// }
/// ```

@optionalTypeArgs TResult? whenOrNull<TResult extends Object?>({TResult? Function( String amount)?  value,TResult? Function()?  unknown,TResult? Function( String amount)?  unverified,}) {final _that = this;
switch (_that) {
case PqzAnonAmount_Value() when value != null:
return value(_that.amount);case PqzAnonAmount_Unknown() when unknown != null:
return unknown();case PqzAnonAmount_Unverified() when unverified != null:
return unverified(_that.amount);case _:
  return null;

}
}

}

/// @nodoc


class PqzAnonAmount_Value extends PqzAnonAmount {
  const PqzAnonAmount_Value({required this.amount}): super._();
  

 final  String amount;

/// Create a copy of PqzAnonAmount
/// with the given fields replaced by the non-null parameter values.
@JsonKey(includeFromJson: false, includeToJson: false)
@pragma('vm:prefer-inline')
$PqzAnonAmount_ValueCopyWith<PqzAnonAmount_Value> get copyWith => _$PqzAnonAmount_ValueCopyWithImpl<PqzAnonAmount_Value>(this, _$identity);



@override
bool operator ==(Object other) {
    return identical(this, other) || (other.runtimeType == runtimeType&&other is PqzAnonAmount_Value&&(identical(other.amount, amount) || other.amount == amount));
}


@override
int get hashCode {
    return Object.hash(runtimeType,amount);
}

@override
String toString() {
    return 'PqzAnonAmount.value(amount: $amount)';
}


}

/// @nodoc
abstract mixin class $PqzAnonAmount_ValueCopyWith<$Res> implements $PqzAnonAmountCopyWith<$Res> {
  factory $PqzAnonAmount_ValueCopyWith(PqzAnonAmount_Value value, $Res Function(PqzAnonAmount_Value) _then) = _$PqzAnonAmount_ValueCopyWithImpl;
@useResult
$Res call({
 String amount
});




}
/// @nodoc
class _$PqzAnonAmount_ValueCopyWithImpl<$Res>
    implements $PqzAnonAmount_ValueCopyWith<$Res> {
  _$PqzAnonAmount_ValueCopyWithImpl(this._self, this._then);

  final PqzAnonAmount_Value _self;
  final $Res Function(PqzAnonAmount_Value) _then;

/// Create a copy of PqzAnonAmount
/// with the given fields replaced by the non-null parameter values.
@pragma('vm:prefer-inline') $Res call({Object? amount = null,}) {
  return _then(PqzAnonAmount_Value(
amount: null == amount ? _self.amount : amount // ignore: cast_nullable_to_non_nullable
as String,
  ));
}


}

/// @nodoc


class PqzAnonAmount_Unknown extends PqzAnonAmount {
  const PqzAnonAmount_Unknown(): super._();
  






@override
bool operator ==(Object other) {
    return identical(this, other) || (other.runtimeType == runtimeType&&other is PqzAnonAmount_Unknown);
}


@override
int get hashCode => runtimeType.hashCode;

@override
String toString() {
    return 'PqzAnonAmount.unknown()';
}


}




/// @nodoc


class PqzAnonAmount_Unverified extends PqzAnonAmount {
  const PqzAnonAmount_Unverified({required this.amount}): super._();
  

 final  String amount;

/// Create a copy of PqzAnonAmount
/// with the given fields replaced by the non-null parameter values.
@JsonKey(includeFromJson: false, includeToJson: false)
@pragma('vm:prefer-inline')
$PqzAnonAmount_UnverifiedCopyWith<PqzAnonAmount_Unverified> get copyWith => _$PqzAnonAmount_UnverifiedCopyWithImpl<PqzAnonAmount_Unverified>(this, _$identity);



@override
bool operator ==(Object other) {
    return identical(this, other) || (other.runtimeType == runtimeType&&other is PqzAnonAmount_Unverified&&(identical(other.amount, amount) || other.amount == amount));
}


@override
int get hashCode {
    return Object.hash(runtimeType,amount);
}

@override
String toString() {
    return 'PqzAnonAmount.unverified(amount: $amount)';
}


}

/// @nodoc
abstract mixin class $PqzAnonAmount_UnverifiedCopyWith<$Res> implements $PqzAnonAmountCopyWith<$Res> {
  factory $PqzAnonAmount_UnverifiedCopyWith(PqzAnonAmount_Unverified value, $Res Function(PqzAnonAmount_Unverified) _then) = _$PqzAnonAmount_UnverifiedCopyWithImpl;
@useResult
$Res call({
 String amount
});




}
/// @nodoc
class _$PqzAnonAmount_UnverifiedCopyWithImpl<$Res>
    implements $PqzAnonAmount_UnverifiedCopyWith<$Res> {
  _$PqzAnonAmount_UnverifiedCopyWithImpl(this._self, this._then);

  final PqzAnonAmount_Unverified _self;
  final $Res Function(PqzAnonAmount_Unverified) _then;

/// Create a copy of PqzAnonAmount
/// with the given fields replaced by the non-null parameter values.
@pragma('vm:prefer-inline') $Res call({Object? amount = null,}) {
  return _then(PqzAnonAmount_Unverified(
amount: null == amount ? _self.amount : amount // ignore: cast_nullable_to_non_nullable
as String,
  ));
}


}

/// @nodoc
mixin _$PqzAnonAuditAmount {





@override
bool operator ==(Object other) {
    return identical(this, other) || (other.runtimeType == runtimeType&&other is PqzAnonAuditAmount);
}


@override
int get hashCode => runtimeType.hashCode;

@override
String toString() {
    return 'PqzAnonAuditAmount()';
}


}

/// @nodoc
class $PqzAnonAuditAmountCopyWith<$Res>  {
$PqzAnonAuditAmountCopyWith(PqzAnonAuditAmount _, $Res Function(PqzAnonAuditAmount) __);
}


/// Adds pattern-matching-related methods to [PqzAnonAuditAmount].
extension PqzAnonAuditAmountPatterns on PqzAnonAuditAmount {
/// A variant of `map` that fallback to returning `orElse`.
///
/// It is equivalent to doing:
/// ```dart
/// switch (sealedClass) {
///   case final Subclass value:
///     return ...;
///   case _:
///     return orElse();
/// }
/// ```

@optionalTypeArgs TResult maybeMap<TResult extends Object?>({TResult Function( PqzAnonAuditAmount_Public value)?  public,TResult Function( PqzAnonAuditAmount_Value value)?  value,TResult Function( PqzAnonAuditAmount_Absent value)?  absent,TResult Function( PqzAnonAuditAmount_Pending value)?  pending,TResult Function( PqzAnonAuditAmount_NotThisKey value)?  notThisKey,TResult Function( PqzAnonAuditAmount_Taxed value)?  taxed,TResult Function( PqzAnonAuditAmount_Refused value)?  refused,required TResult orElse(),}){
final _that = this;
switch (_that) {
case PqzAnonAuditAmount_Public() when public != null:
return public(_that);case PqzAnonAuditAmount_Value() when value != null:
return value(_that);case PqzAnonAuditAmount_Absent() when absent != null:
return absent(_that);case PqzAnonAuditAmount_Pending() when pending != null:
return pending(_that);case PqzAnonAuditAmount_NotThisKey() when notThisKey != null:
return notThisKey(_that);case PqzAnonAuditAmount_Taxed() when taxed != null:
return taxed(_that);case PqzAnonAuditAmount_Refused() when refused != null:
return refused(_that);case _:
  return orElse();

}
}
/// A `switch`-like method, using callbacks.
///
/// Callbacks receives the raw object, upcasted.
/// It is equivalent to doing:
/// ```dart
/// switch (sealedClass) {
///   case final Subclass value:
///     return ...;
///   case final Subclass2 value:
///     return ...;
/// }
/// ```

@optionalTypeArgs TResult map<TResult extends Object?>({required TResult Function( PqzAnonAuditAmount_Public value)  public,required TResult Function( PqzAnonAuditAmount_Value value)  value,required TResult Function( PqzAnonAuditAmount_Absent value)  absent,required TResult Function( PqzAnonAuditAmount_Pending value)  pending,required TResult Function( PqzAnonAuditAmount_NotThisKey value)  notThisKey,required TResult Function( PqzAnonAuditAmount_Taxed value)  taxed,required TResult Function( PqzAnonAuditAmount_Refused value)  refused,}){
final _that = this;
switch (_that) {
case PqzAnonAuditAmount_Public():
return public(_that);case PqzAnonAuditAmount_Value():
return value(_that);case PqzAnonAuditAmount_Absent():
return absent(_that);case PqzAnonAuditAmount_Pending():
return pending(_that);case PqzAnonAuditAmount_NotThisKey():
return notThisKey(_that);case PqzAnonAuditAmount_Taxed():
return taxed(_that);case PqzAnonAuditAmount_Refused():
return refused(_that);}
}
/// A variant of `map` that fallback to returning `null`.
///
/// It is equivalent to doing:
/// ```dart
/// switch (sealedClass) {
///   case final Subclass value:
///     return ...;
///   case _:
///     return null;
/// }
/// ```

@optionalTypeArgs TResult? mapOrNull<TResult extends Object?>({TResult? Function( PqzAnonAuditAmount_Public value)?  public,TResult? Function( PqzAnonAuditAmount_Value value)?  value,TResult? Function( PqzAnonAuditAmount_Absent value)?  absent,TResult? Function( PqzAnonAuditAmount_Pending value)?  pending,TResult? Function( PqzAnonAuditAmount_NotThisKey value)?  notThisKey,TResult? Function( PqzAnonAuditAmount_Taxed value)?  taxed,TResult? Function( PqzAnonAuditAmount_Refused value)?  refused,}){
final _that = this;
switch (_that) {
case PqzAnonAuditAmount_Public() when public != null:
return public(_that);case PqzAnonAuditAmount_Value() when value != null:
return value(_that);case PqzAnonAuditAmount_Absent() when absent != null:
return absent(_that);case PqzAnonAuditAmount_Pending() when pending != null:
return pending(_that);case PqzAnonAuditAmount_NotThisKey() when notThisKey != null:
return notThisKey(_that);case PqzAnonAuditAmount_Taxed() when taxed != null:
return taxed(_that);case PqzAnonAuditAmount_Refused() when refused != null:
return refused(_that);case _:
  return null;

}
}
/// A variant of `when` that fallback to an `orElse` callback.
///
/// It is equivalent to doing:
/// ```dart
/// switch (sealedClass) {
///   case Subclass(:final field):
///     return ...;
///   case _:
///     return orElse();
/// }
/// ```

@optionalTypeArgs TResult maybeWhen<TResult extends Object?>({TResult Function( String amount)?  public,TResult Function( String amount)?  value,TResult Function()?  absent,TResult Function()?  pending,TResult Function()?  notThisKey,TResult Function( List<PqzAuditLeg> legs,  PqzAuditTax tax)?  taxed,TResult Function()?  refused,required TResult orElse(),}) {final _that = this;
switch (_that) {
case PqzAnonAuditAmount_Public() when public != null:
return public(_that.amount);case PqzAnonAuditAmount_Value() when value != null:
return value(_that.amount);case PqzAnonAuditAmount_Absent() when absent != null:
return absent();case PqzAnonAuditAmount_Pending() when pending != null:
return pending();case PqzAnonAuditAmount_NotThisKey() when notThisKey != null:
return notThisKey();case PqzAnonAuditAmount_Taxed() when taxed != null:
return taxed(_that.legs,_that.tax);case PqzAnonAuditAmount_Refused() when refused != null:
return refused();case _:
  return orElse();

}
}
/// A `switch`-like method, using callbacks.
///
/// As opposed to `map`, this offers destructuring.
/// It is equivalent to doing:
/// ```dart
/// switch (sealedClass) {
///   case Subclass(:final field):
///     return ...;
///   case Subclass2(:final field2):
///     return ...;
/// }
/// ```

@optionalTypeArgs TResult when<TResult extends Object?>({required TResult Function( String amount)  public,required TResult Function( String amount)  value,required TResult Function()  absent,required TResult Function()  pending,required TResult Function()  notThisKey,required TResult Function( List<PqzAuditLeg> legs,  PqzAuditTax tax)  taxed,required TResult Function()  refused,}) {final _that = this;
switch (_that) {
case PqzAnonAuditAmount_Public():
return public(_that.amount);case PqzAnonAuditAmount_Value():
return value(_that.amount);case PqzAnonAuditAmount_Absent():
return absent();case PqzAnonAuditAmount_Pending():
return pending();case PqzAnonAuditAmount_NotThisKey():
return notThisKey();case PqzAnonAuditAmount_Taxed():
return taxed(_that.legs,_that.tax);case PqzAnonAuditAmount_Refused():
return refused();}
}
/// A variant of `when` that fallback to returning `null`
///
/// It is equivalent to doing:
/// ```dart
/// switch (sealedClass) {
///   case Subclass(:final field):
///     return ...;
///   case _:
///     return null;
/// }
/// ```

@optionalTypeArgs TResult? whenOrNull<TResult extends Object?>({TResult? Function( String amount)?  public,TResult? Function( String amount)?  value,TResult? Function()?  absent,TResult? Function()?  pending,TResult? Function()?  notThisKey,TResult? Function( List<PqzAuditLeg> legs,  PqzAuditTax tax)?  taxed,TResult? Function()?  refused,}) {final _that = this;
switch (_that) {
case PqzAnonAuditAmount_Public() when public != null:
return public(_that.amount);case PqzAnonAuditAmount_Value() when value != null:
return value(_that.amount);case PqzAnonAuditAmount_Absent() when absent != null:
return absent();case PqzAnonAuditAmount_Pending() when pending != null:
return pending();case PqzAnonAuditAmount_NotThisKey() when notThisKey != null:
return notThisKey();case PqzAnonAuditAmount_Taxed() when taxed != null:
return taxed(_that.legs,_that.tax);case PqzAnonAuditAmount_Refused() when refused != null:
return refused();case _:
  return null;

}
}

}

/// @nodoc


class PqzAnonAuditAmount_Public extends PqzAnonAuditAmount {
  const PqzAnonAuditAmount_Public({required this.amount}): super._();
  

 final  String amount;

/// Create a copy of PqzAnonAuditAmount
/// with the given fields replaced by the non-null parameter values.
@JsonKey(includeFromJson: false, includeToJson: false)
@pragma('vm:prefer-inline')
$PqzAnonAuditAmount_PublicCopyWith<PqzAnonAuditAmount_Public> get copyWith => _$PqzAnonAuditAmount_PublicCopyWithImpl<PqzAnonAuditAmount_Public>(this, _$identity);



@override
bool operator ==(Object other) {
    return identical(this, other) || (other.runtimeType == runtimeType&&other is PqzAnonAuditAmount_Public&&(identical(other.amount, amount) || other.amount == amount));
}


@override
int get hashCode {
    return Object.hash(runtimeType,amount);
}

@override
String toString() {
    return 'PqzAnonAuditAmount.public(amount: $amount)';
}


}

/// @nodoc
abstract mixin class $PqzAnonAuditAmount_PublicCopyWith<$Res> implements $PqzAnonAuditAmountCopyWith<$Res> {
  factory $PqzAnonAuditAmount_PublicCopyWith(PqzAnonAuditAmount_Public value, $Res Function(PqzAnonAuditAmount_Public) _then) = _$PqzAnonAuditAmount_PublicCopyWithImpl;
@useResult
$Res call({
 String amount
});




}
/// @nodoc
class _$PqzAnonAuditAmount_PublicCopyWithImpl<$Res>
    implements $PqzAnonAuditAmount_PublicCopyWith<$Res> {
  _$PqzAnonAuditAmount_PublicCopyWithImpl(this._self, this._then);

  final PqzAnonAuditAmount_Public _self;
  final $Res Function(PqzAnonAuditAmount_Public) _then;

/// Create a copy of PqzAnonAuditAmount
/// with the given fields replaced by the non-null parameter values.
@pragma('vm:prefer-inline') $Res call({Object? amount = null,}) {
  return _then(PqzAnonAuditAmount_Public(
amount: null == amount ? _self.amount : amount // ignore: cast_nullable_to_non_nullable
as String,
  ));
}


}

/// @nodoc


class PqzAnonAuditAmount_Value extends PqzAnonAuditAmount {
  const PqzAnonAuditAmount_Value({required this.amount}): super._();
  

 final  String amount;

/// Create a copy of PqzAnonAuditAmount
/// with the given fields replaced by the non-null parameter values.
@JsonKey(includeFromJson: false, includeToJson: false)
@pragma('vm:prefer-inline')
$PqzAnonAuditAmount_ValueCopyWith<PqzAnonAuditAmount_Value> get copyWith => _$PqzAnonAuditAmount_ValueCopyWithImpl<PqzAnonAuditAmount_Value>(this, _$identity);



@override
bool operator ==(Object other) {
    return identical(this, other) || (other.runtimeType == runtimeType&&other is PqzAnonAuditAmount_Value&&(identical(other.amount, amount) || other.amount == amount));
}


@override
int get hashCode {
    return Object.hash(runtimeType,amount);
}

@override
String toString() {
    return 'PqzAnonAuditAmount.value(amount: $amount)';
}


}

/// @nodoc
abstract mixin class $PqzAnonAuditAmount_ValueCopyWith<$Res> implements $PqzAnonAuditAmountCopyWith<$Res> {
  factory $PqzAnonAuditAmount_ValueCopyWith(PqzAnonAuditAmount_Value value, $Res Function(PqzAnonAuditAmount_Value) _then) = _$PqzAnonAuditAmount_ValueCopyWithImpl;
@useResult
$Res call({
 String amount
});




}
/// @nodoc
class _$PqzAnonAuditAmount_ValueCopyWithImpl<$Res>
    implements $PqzAnonAuditAmount_ValueCopyWith<$Res> {
  _$PqzAnonAuditAmount_ValueCopyWithImpl(this._self, this._then);

  final PqzAnonAuditAmount_Value _self;
  final $Res Function(PqzAnonAuditAmount_Value) _then;

/// Create a copy of PqzAnonAuditAmount
/// with the given fields replaced by the non-null parameter values.
@pragma('vm:prefer-inline') $Res call({Object? amount = null,}) {
  return _then(PqzAnonAuditAmount_Value(
amount: null == amount ? _self.amount : amount // ignore: cast_nullable_to_non_nullable
as String,
  ));
}


}

/// @nodoc


class PqzAnonAuditAmount_Absent extends PqzAnonAuditAmount {
  const PqzAnonAuditAmount_Absent(): super._();
  






@override
bool operator ==(Object other) {
    return identical(this, other) || (other.runtimeType == runtimeType&&other is PqzAnonAuditAmount_Absent);
}


@override
int get hashCode => runtimeType.hashCode;

@override
String toString() {
    return 'PqzAnonAuditAmount.absent()';
}


}




/// @nodoc


class PqzAnonAuditAmount_Pending extends PqzAnonAuditAmount {
  const PqzAnonAuditAmount_Pending(): super._();
  






@override
bool operator ==(Object other) {
    return identical(this, other) || (other.runtimeType == runtimeType&&other is PqzAnonAuditAmount_Pending);
}


@override
int get hashCode => runtimeType.hashCode;

@override
String toString() {
    return 'PqzAnonAuditAmount.pending()';
}


}




/// @nodoc


class PqzAnonAuditAmount_NotThisKey extends PqzAnonAuditAmount {
  const PqzAnonAuditAmount_NotThisKey(): super._();
  






@override
bool operator ==(Object other) {
    return identical(this, other) || (other.runtimeType == runtimeType&&other is PqzAnonAuditAmount_NotThisKey);
}


@override
int get hashCode => runtimeType.hashCode;

@override
String toString() {
    return 'PqzAnonAuditAmount.notThisKey()';
}


}




/// @nodoc


class PqzAnonAuditAmount_Taxed extends PqzAnonAuditAmount {
  const PqzAnonAuditAmount_Taxed({required  List<PqzAuditLeg> legs, required this.tax}): _legs = legs,super._();
  

 final  List<PqzAuditLeg> _legs;
 List<PqzAuditLeg> get legs {
  if (_legs is EqualUnmodifiableListView) return _legs;
  // ignore: implicit_dynamic_type
  return EqualUnmodifiableListView(_legs);
}

 final  PqzAuditTax tax;

/// Create a copy of PqzAnonAuditAmount
/// with the given fields replaced by the non-null parameter values.
@JsonKey(includeFromJson: false, includeToJson: false)
@pragma('vm:prefer-inline')
$PqzAnonAuditAmount_TaxedCopyWith<PqzAnonAuditAmount_Taxed> get copyWith => _$PqzAnonAuditAmount_TaxedCopyWithImpl<PqzAnonAuditAmount_Taxed>(this, _$identity);



@override
bool operator ==(Object other) {
    return identical(this, other) || (other.runtimeType == runtimeType&&other is PqzAnonAuditAmount_Taxed&&const DeepCollectionEquality().equals(other.legs, _legs)&&(identical(other.tax, tax) || other.tax == tax));
}


@override
int get hashCode {
    return Object.hash(runtimeType,const DeepCollectionEquality().hash(_legs),tax);
}

@override
String toString() {
    return 'PqzAnonAuditAmount.taxed(legs: $legs, tax: $tax)';
}


}

/// @nodoc
abstract mixin class $PqzAnonAuditAmount_TaxedCopyWith<$Res> implements $PqzAnonAuditAmountCopyWith<$Res> {
  factory $PqzAnonAuditAmount_TaxedCopyWith(PqzAnonAuditAmount_Taxed value, $Res Function(PqzAnonAuditAmount_Taxed) _then) = _$PqzAnonAuditAmount_TaxedCopyWithImpl;
@useResult
$Res call({
 List<PqzAuditLeg> legs, PqzAuditTax tax
});




}
/// @nodoc
class _$PqzAnonAuditAmount_TaxedCopyWithImpl<$Res>
    implements $PqzAnonAuditAmount_TaxedCopyWith<$Res> {
  _$PqzAnonAuditAmount_TaxedCopyWithImpl(this._self, this._then);

  final PqzAnonAuditAmount_Taxed _self;
  final $Res Function(PqzAnonAuditAmount_Taxed) _then;

/// Create a copy of PqzAnonAuditAmount
/// with the given fields replaced by the non-null parameter values.
@pragma('vm:prefer-inline') $Res call({Object? legs = null,Object? tax = null,}) {
  return _then(PqzAnonAuditAmount_Taxed(
legs: null == legs ? _self._legs : legs // ignore: cast_nullable_to_non_nullable
as List<PqzAuditLeg>,tax: null == tax ? _self.tax : tax // ignore: cast_nullable_to_non_nullable
as PqzAuditTax,
  ));
}


}

/// @nodoc


class PqzAnonAuditAmount_Refused extends PqzAnonAuditAmount {
  const PqzAnonAuditAmount_Refused(): super._();
  






@override
bool operator ==(Object other) {
    return identical(this, other) || (other.runtimeType == runtimeType&&other is PqzAnonAuditAmount_Refused);
}


@override
int get hashCode => runtimeType.hashCode;

@override
String toString() {
    return 'PqzAnonAuditAmount.refused()';
}


}




/// @nodoc
mixin _$PqzAnonAuditLink {





@override
bool operator ==(Object other) {
    return identical(this, other) || (other.runtimeType == runtimeType&&other is PqzAnonAuditLink);
}


@override
int get hashCode => runtimeType.hashCode;

@override
String toString() {
    return 'PqzAnonAuditLink()';
}


}

/// @nodoc
class $PqzAnonAuditLinkCopyWith<$Res>  {
$PqzAnonAuditLinkCopyWith(PqzAnonAuditLink _, $Res Function(PqzAnonAuditLink) __);
}


/// Adds pattern-matching-related methods to [PqzAnonAuditLink].
extension PqzAnonAuditLinkPatterns on PqzAnonAuditLink {
/// A variant of `map` that fallback to returning `orElse`.
///
/// It is equivalent to doing:
/// ```dart
/// switch (sealedClass) {
///   case final Subclass value:
///     return ...;
///   case _:
///     return orElse();
/// }
/// ```

@optionalTypeArgs TResult maybeMap<TResult extends Object?>({TResult Function( PqzAnonAuditLink_Deposit value)?  deposit,TResult Function( PqzAnonAuditLink_Absent value)?  absent,TResult Function( PqzAnonAuditLink_Pending value)?  pending,TResult Function( PqzAnonAuditLink_NotThisKey value)?  notThisKey,TResult Function( PqzAnonAuditLink_HistoryUnavailable value)?  historyUnavailable,TResult Function( PqzAnonAuditLink_Mismatched value)?  mismatched,TResult Function( PqzAnonAuditLink_LandedProofRefused value)?  landedProofRefused,TResult Function( PqzAnonAuditLink_Refused value)?  refused,required TResult orElse(),}){
final _that = this;
switch (_that) {
case PqzAnonAuditLink_Deposit() when deposit != null:
return deposit(_that);case PqzAnonAuditLink_Absent() when absent != null:
return absent(_that);case PqzAnonAuditLink_Pending() when pending != null:
return pending(_that);case PqzAnonAuditLink_NotThisKey() when notThisKey != null:
return notThisKey(_that);case PqzAnonAuditLink_HistoryUnavailable() when historyUnavailable != null:
return historyUnavailable(_that);case PqzAnonAuditLink_Mismatched() when mismatched != null:
return mismatched(_that);case PqzAnonAuditLink_LandedProofRefused() when landedProofRefused != null:
return landedProofRefused(_that);case PqzAnonAuditLink_Refused() when refused != null:
return refused(_that);case _:
  return orElse();

}
}
/// A `switch`-like method, using callbacks.
///
/// Callbacks receives the raw object, upcasted.
/// It is equivalent to doing:
/// ```dart
/// switch (sealedClass) {
///   case final Subclass value:
///     return ...;
///   case final Subclass2 value:
///     return ...;
/// }
/// ```

@optionalTypeArgs TResult map<TResult extends Object?>({required TResult Function( PqzAnonAuditLink_Deposit value)  deposit,required TResult Function( PqzAnonAuditLink_Absent value)  absent,required TResult Function( PqzAnonAuditLink_Pending value)  pending,required TResult Function( PqzAnonAuditLink_NotThisKey value)  notThisKey,required TResult Function( PqzAnonAuditLink_HistoryUnavailable value)  historyUnavailable,required TResult Function( PqzAnonAuditLink_Mismatched value)  mismatched,required TResult Function( PqzAnonAuditLink_LandedProofRefused value)  landedProofRefused,required TResult Function( PqzAnonAuditLink_Refused value)  refused,}){
final _that = this;
switch (_that) {
case PqzAnonAuditLink_Deposit():
return deposit(_that);case PqzAnonAuditLink_Absent():
return absent(_that);case PqzAnonAuditLink_Pending():
return pending(_that);case PqzAnonAuditLink_NotThisKey():
return notThisKey(_that);case PqzAnonAuditLink_HistoryUnavailable():
return historyUnavailable(_that);case PqzAnonAuditLink_Mismatched():
return mismatched(_that);case PqzAnonAuditLink_LandedProofRefused():
return landedProofRefused(_that);case PqzAnonAuditLink_Refused():
return refused(_that);}
}
/// A variant of `map` that fallback to returning `null`.
///
/// It is equivalent to doing:
/// ```dart
/// switch (sealedClass) {
///   case final Subclass value:
///     return ...;
///   case _:
///     return null;
/// }
/// ```

@optionalTypeArgs TResult? mapOrNull<TResult extends Object?>({TResult? Function( PqzAnonAuditLink_Deposit value)?  deposit,TResult? Function( PqzAnonAuditLink_Absent value)?  absent,TResult? Function( PqzAnonAuditLink_Pending value)?  pending,TResult? Function( PqzAnonAuditLink_NotThisKey value)?  notThisKey,TResult? Function( PqzAnonAuditLink_HistoryUnavailable value)?  historyUnavailable,TResult? Function( PqzAnonAuditLink_Mismatched value)?  mismatched,TResult? Function( PqzAnonAuditLink_LandedProofRefused value)?  landedProofRefused,TResult? Function( PqzAnonAuditLink_Refused value)?  refused,}){
final _that = this;
switch (_that) {
case PqzAnonAuditLink_Deposit() when deposit != null:
return deposit(_that);case PqzAnonAuditLink_Absent() when absent != null:
return absent(_that);case PqzAnonAuditLink_Pending() when pending != null:
return pending(_that);case PqzAnonAuditLink_NotThisKey() when notThisKey != null:
return notThisKey(_that);case PqzAnonAuditLink_HistoryUnavailable() when historyUnavailable != null:
return historyUnavailable(_that);case PqzAnonAuditLink_Mismatched() when mismatched != null:
return mismatched(_that);case PqzAnonAuditLink_LandedProofRefused() when landedProofRefused != null:
return landedProofRefused(_that);case PqzAnonAuditLink_Refused() when refused != null:
return refused(_that);case _:
  return null;

}
}
/// A variant of `when` that fallback to an `orElse` callback.
///
/// It is equivalent to doing:
/// ```dart
/// switch (sealedClass) {
///   case Subclass(:final field):
///     return ...;
///   case _:
///     return orElse();
/// }
/// ```

@optionalTypeArgs TResult maybeWhen<TResult extends Object?>({TResult Function( BigInt depositNo,  bool replacement)?  deposit,TResult Function()?  absent,TResult Function()?  pending,TResult Function()?  notThisKey,TResult Function()?  historyUnavailable,TResult Function()?  mismatched,TResult Function( String proofHash,  String statementHash,  String verifier,  int pqzVerifierEpoch,  String tx,  BigInt block)?  landedProofRefused,TResult Function()?  refused,required TResult orElse(),}) {final _that = this;
switch (_that) {
case PqzAnonAuditLink_Deposit() when deposit != null:
return deposit(_that.depositNo,_that.replacement);case PqzAnonAuditLink_Absent() when absent != null:
return absent();case PqzAnonAuditLink_Pending() when pending != null:
return pending();case PqzAnonAuditLink_NotThisKey() when notThisKey != null:
return notThisKey();case PqzAnonAuditLink_HistoryUnavailable() when historyUnavailable != null:
return historyUnavailable();case PqzAnonAuditLink_Mismatched() when mismatched != null:
return mismatched();case PqzAnonAuditLink_LandedProofRefused() when landedProofRefused != null:
return landedProofRefused(_that.proofHash,_that.statementHash,_that.verifier,_that.pqzVerifierEpoch,_that.tx,_that.block);case PqzAnonAuditLink_Refused() when refused != null:
return refused();case _:
  return orElse();

}
}
/// A `switch`-like method, using callbacks.
///
/// As opposed to `map`, this offers destructuring.
/// It is equivalent to doing:
/// ```dart
/// switch (sealedClass) {
///   case Subclass(:final field):
///     return ...;
///   case Subclass2(:final field2):
///     return ...;
/// }
/// ```

@optionalTypeArgs TResult when<TResult extends Object?>({required TResult Function( BigInt depositNo,  bool replacement)  deposit,required TResult Function()  absent,required TResult Function()  pending,required TResult Function()  notThisKey,required TResult Function()  historyUnavailable,required TResult Function()  mismatched,required TResult Function( String proofHash,  String statementHash,  String verifier,  int pqzVerifierEpoch,  String tx,  BigInt block)  landedProofRefused,required TResult Function()  refused,}) {final _that = this;
switch (_that) {
case PqzAnonAuditLink_Deposit():
return deposit(_that.depositNo,_that.replacement);case PqzAnonAuditLink_Absent():
return absent();case PqzAnonAuditLink_Pending():
return pending();case PqzAnonAuditLink_NotThisKey():
return notThisKey();case PqzAnonAuditLink_HistoryUnavailable():
return historyUnavailable();case PqzAnonAuditLink_Mismatched():
return mismatched();case PqzAnonAuditLink_LandedProofRefused():
return landedProofRefused(_that.proofHash,_that.statementHash,_that.verifier,_that.pqzVerifierEpoch,_that.tx,_that.block);case PqzAnonAuditLink_Refused():
return refused();}
}
/// A variant of `when` that fallback to returning `null`
///
/// It is equivalent to doing:
/// ```dart
/// switch (sealedClass) {
///   case Subclass(:final field):
///     return ...;
///   case _:
///     return null;
/// }
/// ```

@optionalTypeArgs TResult? whenOrNull<TResult extends Object?>({TResult? Function( BigInt depositNo,  bool replacement)?  deposit,TResult? Function()?  absent,TResult? Function()?  pending,TResult? Function()?  notThisKey,TResult? Function()?  historyUnavailable,TResult? Function()?  mismatched,TResult? Function( String proofHash,  String statementHash,  String verifier,  int pqzVerifierEpoch,  String tx,  BigInt block)?  landedProofRefused,TResult? Function()?  refused,}) {final _that = this;
switch (_that) {
case PqzAnonAuditLink_Deposit() when deposit != null:
return deposit(_that.depositNo,_that.replacement);case PqzAnonAuditLink_Absent() when absent != null:
return absent();case PqzAnonAuditLink_Pending() when pending != null:
return pending();case PqzAnonAuditLink_NotThisKey() when notThisKey != null:
return notThisKey();case PqzAnonAuditLink_HistoryUnavailable() when historyUnavailable != null:
return historyUnavailable();case PqzAnonAuditLink_Mismatched() when mismatched != null:
return mismatched();case PqzAnonAuditLink_LandedProofRefused() when landedProofRefused != null:
return landedProofRefused(_that.proofHash,_that.statementHash,_that.verifier,_that.pqzVerifierEpoch,_that.tx,_that.block);case PqzAnonAuditLink_Refused() when refused != null:
return refused();case _:
  return null;

}
}

}

/// @nodoc


class PqzAnonAuditLink_Deposit extends PqzAnonAuditLink {
  const PqzAnonAuditLink_Deposit({required this.depositNo, required this.replacement}): super._();
  

 final  BigInt depositNo;
 final  bool replacement;

/// Create a copy of PqzAnonAuditLink
/// with the given fields replaced by the non-null parameter values.
@JsonKey(includeFromJson: false, includeToJson: false)
@pragma('vm:prefer-inline')
$PqzAnonAuditLink_DepositCopyWith<PqzAnonAuditLink_Deposit> get copyWith => _$PqzAnonAuditLink_DepositCopyWithImpl<PqzAnonAuditLink_Deposit>(this, _$identity);



@override
bool operator ==(Object other) {
    return identical(this, other) || (other.runtimeType == runtimeType&&other is PqzAnonAuditLink_Deposit&&(identical(other.depositNo, depositNo) || other.depositNo == depositNo)&&(identical(other.replacement, replacement) || other.replacement == replacement));
}


@override
int get hashCode {
    return Object.hash(runtimeType,depositNo,replacement);
}

@override
String toString() {
    return 'PqzAnonAuditLink.deposit(depositNo: $depositNo, replacement: $replacement)';
}


}

/// @nodoc
abstract mixin class $PqzAnonAuditLink_DepositCopyWith<$Res> implements $PqzAnonAuditLinkCopyWith<$Res> {
  factory $PqzAnonAuditLink_DepositCopyWith(PqzAnonAuditLink_Deposit value, $Res Function(PqzAnonAuditLink_Deposit) _then) = _$PqzAnonAuditLink_DepositCopyWithImpl;
@useResult
$Res call({
 BigInt depositNo, bool replacement
});




}
/// @nodoc
class _$PqzAnonAuditLink_DepositCopyWithImpl<$Res>
    implements $PqzAnonAuditLink_DepositCopyWith<$Res> {
  _$PqzAnonAuditLink_DepositCopyWithImpl(this._self, this._then);

  final PqzAnonAuditLink_Deposit _self;
  final $Res Function(PqzAnonAuditLink_Deposit) _then;

/// Create a copy of PqzAnonAuditLink
/// with the given fields replaced by the non-null parameter values.
@pragma('vm:prefer-inline') $Res call({Object? depositNo = null,Object? replacement = null,}) {
  return _then(PqzAnonAuditLink_Deposit(
depositNo: null == depositNo ? _self.depositNo : depositNo // ignore: cast_nullable_to_non_nullable
as BigInt,replacement: null == replacement ? _self.replacement : replacement // ignore: cast_nullable_to_non_nullable
as bool,
  ));
}


}

/// @nodoc


class PqzAnonAuditLink_Absent extends PqzAnonAuditLink {
  const PqzAnonAuditLink_Absent(): super._();
  






@override
bool operator ==(Object other) {
    return identical(this, other) || (other.runtimeType == runtimeType&&other is PqzAnonAuditLink_Absent);
}


@override
int get hashCode => runtimeType.hashCode;

@override
String toString() {
    return 'PqzAnonAuditLink.absent()';
}


}




/// @nodoc


class PqzAnonAuditLink_Pending extends PqzAnonAuditLink {
  const PqzAnonAuditLink_Pending(): super._();
  






@override
bool operator ==(Object other) {
    return identical(this, other) || (other.runtimeType == runtimeType&&other is PqzAnonAuditLink_Pending);
}


@override
int get hashCode => runtimeType.hashCode;

@override
String toString() {
    return 'PqzAnonAuditLink.pending()';
}


}




/// @nodoc


class PqzAnonAuditLink_NotThisKey extends PqzAnonAuditLink {
  const PqzAnonAuditLink_NotThisKey(): super._();
  






@override
bool operator ==(Object other) {
    return identical(this, other) || (other.runtimeType == runtimeType&&other is PqzAnonAuditLink_NotThisKey);
}


@override
int get hashCode => runtimeType.hashCode;

@override
String toString() {
    return 'PqzAnonAuditLink.notThisKey()';
}


}




/// @nodoc


class PqzAnonAuditLink_HistoryUnavailable extends PqzAnonAuditLink {
  const PqzAnonAuditLink_HistoryUnavailable(): super._();
  






@override
bool operator ==(Object other) {
    return identical(this, other) || (other.runtimeType == runtimeType&&other is PqzAnonAuditLink_HistoryUnavailable);
}


@override
int get hashCode => runtimeType.hashCode;

@override
String toString() {
    return 'PqzAnonAuditLink.historyUnavailable()';
}


}




/// @nodoc


class PqzAnonAuditLink_Mismatched extends PqzAnonAuditLink {
  const PqzAnonAuditLink_Mismatched(): super._();
  






@override
bool operator ==(Object other) {
    return identical(this, other) || (other.runtimeType == runtimeType&&other is PqzAnonAuditLink_Mismatched);
}


@override
int get hashCode => runtimeType.hashCode;

@override
String toString() {
    return 'PqzAnonAuditLink.mismatched()';
}


}




/// @nodoc


class PqzAnonAuditLink_LandedProofRefused extends PqzAnonAuditLink {
  const PqzAnonAuditLink_LandedProofRefused({required this.proofHash, required this.statementHash, required this.verifier, required this.pqzVerifierEpoch, required this.tx, required this.block}): super._();
  

/// the record's
 final  String proofHash;
 final  String statementHash;
 final  String verifier;
 final  int pqzVerifierEpoch;
/// the landing transaction and its block
 final  String tx;
 final  BigInt block;

/// Create a copy of PqzAnonAuditLink
/// with the given fields replaced by the non-null parameter values.
@JsonKey(includeFromJson: false, includeToJson: false)
@pragma('vm:prefer-inline')
$PqzAnonAuditLink_LandedProofRefusedCopyWith<PqzAnonAuditLink_LandedProofRefused> get copyWith => _$PqzAnonAuditLink_LandedProofRefusedCopyWithImpl<PqzAnonAuditLink_LandedProofRefused>(this, _$identity);



@override
bool operator ==(Object other) {
    return identical(this, other) || (other.runtimeType == runtimeType&&other is PqzAnonAuditLink_LandedProofRefused&&(identical(other.proofHash, proofHash) || other.proofHash == proofHash)&&(identical(other.statementHash, statementHash) || other.statementHash == statementHash)&&(identical(other.verifier, verifier) || other.verifier == verifier)&&(identical(other.pqzVerifierEpoch, pqzVerifierEpoch) || other.pqzVerifierEpoch == pqzVerifierEpoch)&&(identical(other.tx, tx) || other.tx == tx)&&(identical(other.block, block) || other.block == block));
}


@override
int get hashCode {
    return Object.hash(runtimeType,proofHash,statementHash,verifier,pqzVerifierEpoch,tx,block);
}

@override
String toString() {
    return 'PqzAnonAuditLink.landedProofRefused(proofHash: $proofHash, statementHash: $statementHash, verifier: $verifier, pqzVerifierEpoch: $pqzVerifierEpoch, tx: $tx, block: $block)';
}


}

/// @nodoc
abstract mixin class $PqzAnonAuditLink_LandedProofRefusedCopyWith<$Res> implements $PqzAnonAuditLinkCopyWith<$Res> {
  factory $PqzAnonAuditLink_LandedProofRefusedCopyWith(PqzAnonAuditLink_LandedProofRefused value, $Res Function(PqzAnonAuditLink_LandedProofRefused) _then) = _$PqzAnonAuditLink_LandedProofRefusedCopyWithImpl;
@useResult
$Res call({
 String proofHash, String statementHash, String verifier, int pqzVerifierEpoch, String tx, BigInt block
});




}
/// @nodoc
class _$PqzAnonAuditLink_LandedProofRefusedCopyWithImpl<$Res>
    implements $PqzAnonAuditLink_LandedProofRefusedCopyWith<$Res> {
  _$PqzAnonAuditLink_LandedProofRefusedCopyWithImpl(this._self, this._then);

  final PqzAnonAuditLink_LandedProofRefused _self;
  final $Res Function(PqzAnonAuditLink_LandedProofRefused) _then;

/// Create a copy of PqzAnonAuditLink
/// with the given fields replaced by the non-null parameter values.
@pragma('vm:prefer-inline') $Res call({Object? proofHash = null,Object? statementHash = null,Object? verifier = null,Object? pqzVerifierEpoch = null,Object? tx = null,Object? block = null,}) {
  return _then(PqzAnonAuditLink_LandedProofRefused(
proofHash: null == proofHash ? _self.proofHash : proofHash // ignore: cast_nullable_to_non_nullable
as String,statementHash: null == statementHash ? _self.statementHash : statementHash // ignore: cast_nullable_to_non_nullable
as String,verifier: null == verifier ? _self.verifier : verifier // ignore: cast_nullable_to_non_nullable
as String,pqzVerifierEpoch: null == pqzVerifierEpoch ? _self.pqzVerifierEpoch : pqzVerifierEpoch // ignore: cast_nullable_to_non_nullable
as int,tx: null == tx ? _self.tx : tx // ignore: cast_nullable_to_non_nullable
as String,block: null == block ? _self.block : block // ignore: cast_nullable_to_non_nullable
as BigInt,
  ));
}


}

/// @nodoc


class PqzAnonAuditLink_Refused extends PqzAnonAuditLink {
  const PqzAnonAuditLink_Refused(): super._();
  






@override
bool operator ==(Object other) {
    return identical(this, other) || (other.runtimeType == runtimeType&&other is PqzAnonAuditLink_Refused);
}


@override
int get hashCode => runtimeType.hashCode;

@override
String toString() {
    return 'PqzAnonAuditLink.refused()';
}


}




/// @nodoc
mixin _$PqzAnonCarrier {





@override
bool operator ==(Object other) {
    return identical(this, other) || (other.runtimeType == runtimeType&&other is PqzAnonCarrier);
}


@override
int get hashCode => runtimeType.hashCode;

@override
String toString() {
    return 'PqzAnonCarrier()';
}


}

/// @nodoc
class $PqzAnonCarrierCopyWith<$Res>  {
$PqzAnonCarrierCopyWith(PqzAnonCarrier _, $Res Function(PqzAnonCarrier) __);
}


/// Adds pattern-matching-related methods to [PqzAnonCarrier].
extension PqzAnonCarrierPatterns on PqzAnonCarrier {
/// A variant of `map` that fallback to returning `orElse`.
///
/// It is equivalent to doing:
/// ```dart
/// switch (sealedClass) {
///   case final Subclass value:
///     return ...;
///   case _:
///     return orElse();
/// }
/// ```

@optionalTypeArgs TResult maybeMap<TResult extends Object?>({TResult Function( PqzAnonCarrier_Relayer value)?  relayer,TResult Function( PqzAnonCarrier_Own value)?  own,required TResult orElse(),}){
final _that = this;
switch (_that) {
case PqzAnonCarrier_Relayer() when relayer != null:
return relayer(_that);case PqzAnonCarrier_Own() when own != null:
return own(_that);case _:
  return orElse();

}
}
/// A `switch`-like method, using callbacks.
///
/// Callbacks receives the raw object, upcasted.
/// It is equivalent to doing:
/// ```dart
/// switch (sealedClass) {
///   case final Subclass value:
///     return ...;
///   case final Subclass2 value:
///     return ...;
/// }
/// ```

@optionalTypeArgs TResult map<TResult extends Object?>({required TResult Function( PqzAnonCarrier_Relayer value)  relayer,required TResult Function( PqzAnonCarrier_Own value)  own,}){
final _that = this;
switch (_that) {
case PqzAnonCarrier_Relayer():
return relayer(_that);case PqzAnonCarrier_Own():
return own(_that);}
}
/// A variant of `map` that fallback to returning `null`.
///
/// It is equivalent to doing:
/// ```dart
/// switch (sealedClass) {
///   case final Subclass value:
///     return ...;
///   case _:
///     return null;
/// }
/// ```

@optionalTypeArgs TResult? mapOrNull<TResult extends Object?>({TResult? Function( PqzAnonCarrier_Relayer value)?  relayer,TResult? Function( PqzAnonCarrier_Own value)?  own,}){
final _that = this;
switch (_that) {
case PqzAnonCarrier_Relayer() when relayer != null:
return relayer(_that);case PqzAnonCarrier_Own() when own != null:
return own(_that);case _:
  return null;

}
}
/// A variant of `when` that fallback to an `orElse` callback.
///
/// It is equivalent to doing:
/// ```dart
/// switch (sealedClass) {
///   case Subclass(:final field):
///     return ...;
///   case _:
///     return orElse();
/// }
/// ```

@optionalTypeArgs TResult maybeWhen<TResult extends Object?>({TResult Function( PqzAnonRelayer relayer)?  relayer,TResult Function( String account,  bool linked,  String? feeB,  String? feeL)?  own,required TResult orElse(),}) {final _that = this;
switch (_that) {
case PqzAnonCarrier_Relayer() when relayer != null:
return relayer(_that.relayer);case PqzAnonCarrier_Own() when own != null:
return own(_that.account,_that.linked,_that.feeB,_that.feeL);case _:
  return orElse();

}
}
/// A `switch`-like method, using callbacks.
///
/// As opposed to `map`, this offers destructuring.
/// It is equivalent to doing:
/// ```dart
/// switch (sealedClass) {
///   case Subclass(:final field):
///     return ...;
///   case Subclass2(:final field2):
///     return ...;
/// }
/// ```

@optionalTypeArgs TResult when<TResult extends Object?>({required TResult Function( PqzAnonRelayer relayer)  relayer,required TResult Function( String account,  bool linked,  String? feeB,  String? feeL)  own,}) {final _that = this;
switch (_that) {
case PqzAnonCarrier_Relayer():
return relayer(_that.relayer);case PqzAnonCarrier_Own():
return own(_that.account,_that.linked,_that.feeB,_that.feeL);}
}
/// A variant of `when` that fallback to returning `null`
///
/// It is equivalent to doing:
/// ```dart
/// switch (sealedClass) {
///   case Subclass(:final field):
///     return ...;
///   case _:
///     return null;
/// }
/// ```

@optionalTypeArgs TResult? whenOrNull<TResult extends Object?>({TResult? Function( PqzAnonRelayer relayer)?  relayer,TResult? Function( String account,  bool linked,  String? feeB,  String? feeL)?  own,}) {final _that = this;
switch (_that) {
case PqzAnonCarrier_Relayer() when relayer != null:
return relayer(_that.relayer);case PqzAnonCarrier_Own() when own != null:
return own(_that.account,_that.linked,_that.feeB,_that.feeL);case _:
  return null;

}
}

}

/// @nodoc


class PqzAnonCarrier_Relayer extends PqzAnonCarrier {
  const PqzAnonCarrier_Relayer({required this.relayer}): super._();
  

 final  PqzAnonRelayer relayer;

/// Create a copy of PqzAnonCarrier
/// with the given fields replaced by the non-null parameter values.
@JsonKey(includeFromJson: false, includeToJson: false)
@pragma('vm:prefer-inline')
$PqzAnonCarrier_RelayerCopyWith<PqzAnonCarrier_Relayer> get copyWith => _$PqzAnonCarrier_RelayerCopyWithImpl<PqzAnonCarrier_Relayer>(this, _$identity);



@override
bool operator ==(Object other) {
    return identical(this, other) || (other.runtimeType == runtimeType&&other is PqzAnonCarrier_Relayer&&(identical(other.relayer, relayer) || other.relayer == relayer));
}


@override
int get hashCode {
    return Object.hash(runtimeType,relayer);
}

@override
String toString() {
    return 'PqzAnonCarrier.relayer(relayer: $relayer)';
}


}

/// @nodoc
abstract mixin class $PqzAnonCarrier_RelayerCopyWith<$Res> implements $PqzAnonCarrierCopyWith<$Res> {
  factory $PqzAnonCarrier_RelayerCopyWith(PqzAnonCarrier_Relayer value, $Res Function(PqzAnonCarrier_Relayer) _then) = _$PqzAnonCarrier_RelayerCopyWithImpl;
@useResult
$Res call({
 PqzAnonRelayer relayer
});




}
/// @nodoc
class _$PqzAnonCarrier_RelayerCopyWithImpl<$Res>
    implements $PqzAnonCarrier_RelayerCopyWith<$Res> {
  _$PqzAnonCarrier_RelayerCopyWithImpl(this._self, this._then);

  final PqzAnonCarrier_Relayer _self;
  final $Res Function(PqzAnonCarrier_Relayer) _then;

/// Create a copy of PqzAnonCarrier
/// with the given fields replaced by the non-null parameter values.
@pragma('vm:prefer-inline') $Res call({Object? relayer = null,}) {
  return _then(PqzAnonCarrier_Relayer(
relayer: null == relayer ? _self.relayer : relayer // ignore: cast_nullable_to_non_nullable
as PqzAnonRelayer,
  ));
}


}

/// @nodoc


class PqzAnonCarrier_Own extends PqzAnonCarrier {
  const PqzAnonCarrier_Own({required this.account, required this.linked, this.feeB, this.feeL}): super._();
  

 final  String account;
 final  bool linked;
 final  String? feeB;
 final  String? feeL;

/// Create a copy of PqzAnonCarrier
/// with the given fields replaced by the non-null parameter values.
@JsonKey(includeFromJson: false, includeToJson: false)
@pragma('vm:prefer-inline')
$PqzAnonCarrier_OwnCopyWith<PqzAnonCarrier_Own> get copyWith => _$PqzAnonCarrier_OwnCopyWithImpl<PqzAnonCarrier_Own>(this, _$identity);



@override
bool operator ==(Object other) {
    return identical(this, other) || (other.runtimeType == runtimeType&&other is PqzAnonCarrier_Own&&(identical(other.account, account) || other.account == account)&&(identical(other.linked, linked) || other.linked == linked)&&(identical(other.feeB, feeB) || other.feeB == feeB)&&(identical(other.feeL, feeL) || other.feeL == feeL));
}


@override
int get hashCode {
    return Object.hash(runtimeType,account,linked,feeB,feeL);
}

@override
String toString() {
    return 'PqzAnonCarrier.own(account: $account, linked: $linked, feeB: $feeB, feeL: $feeL)';
}


}

/// @nodoc
abstract mixin class $PqzAnonCarrier_OwnCopyWith<$Res> implements $PqzAnonCarrierCopyWith<$Res> {
  factory $PqzAnonCarrier_OwnCopyWith(PqzAnonCarrier_Own value, $Res Function(PqzAnonCarrier_Own) _then) = _$PqzAnonCarrier_OwnCopyWithImpl;
@useResult
$Res call({
 String account, bool linked, String? feeB, String? feeL
});




}
/// @nodoc
class _$PqzAnonCarrier_OwnCopyWithImpl<$Res>
    implements $PqzAnonCarrier_OwnCopyWith<$Res> {
  _$PqzAnonCarrier_OwnCopyWithImpl(this._self, this._then);

  final PqzAnonCarrier_Own _self;
  final $Res Function(PqzAnonCarrier_Own) _then;

/// Create a copy of PqzAnonCarrier
/// with the given fields replaced by the non-null parameter values.
@pragma('vm:prefer-inline') $Res call({Object? account = null,Object? linked = null,Object? feeB = freezed,Object? feeL = freezed,}) {
  return _then(PqzAnonCarrier_Own(
account: null == account ? _self.account : account // ignore: cast_nullable_to_non_nullable
as String,linked: null == linked ? _self.linked : linked // ignore: cast_nullable_to_non_nullable
as bool,feeB: freezed == feeB ? _self.feeB : feeB // ignore: cast_nullable_to_non_nullable
as String?,feeL: freezed == feeL ? _self.feeL : feeL // ignore: cast_nullable_to_non_nullable
as String?,
  ));
}


}

/// @nodoc
mixin _$PqzAnonCustodyRecord {





@override
bool operator ==(Object other) {
    return identical(this, other) || (other.runtimeType == runtimeType&&other is PqzAnonCustodyRecord);
}


@override
int get hashCode => runtimeType.hashCode;

@override
String toString() {
    return 'PqzAnonCustodyRecord()';
}


}

/// @nodoc
class $PqzAnonCustodyRecordCopyWith<$Res>  {
$PqzAnonCustodyRecordCopyWith(PqzAnonCustodyRecord _, $Res Function(PqzAnonCustodyRecord) __);
}


/// Adds pattern-matching-related methods to [PqzAnonCustodyRecord].
extension PqzAnonCustodyRecordPatterns on PqzAnonCustodyRecord {
/// A variant of `map` that fallback to returning `orElse`.
///
/// It is equivalent to doing:
/// ```dart
/// switch (sealedClass) {
///   case final Subclass value:
///     return ...;
///   case _:
///     return orElse();
/// }
/// ```

@optionalTypeArgs TResult maybeMap<TResult extends Object?>({TResult Function( PqzAnonCustodyRecord_DepositPublic value)?  depositPublic,TResult Function( PqzAnonCustodyRecord_DepositHidden value)?  depositHidden,TResult Function( PqzAnonCustodyRecord_KemVersion value)?  kemVersion,TResult Function( PqzAnonCustodyRecord_Request value)?  request,required TResult orElse(),}){
final _that = this;
switch (_that) {
case PqzAnonCustodyRecord_DepositPublic() when depositPublic != null:
return depositPublic(_that);case PqzAnonCustodyRecord_DepositHidden() when depositHidden != null:
return depositHidden(_that);case PqzAnonCustodyRecord_KemVersion() when kemVersion != null:
return kemVersion(_that);case PqzAnonCustodyRecord_Request() when request != null:
return request(_that);case _:
  return orElse();

}
}
/// A `switch`-like method, using callbacks.
///
/// Callbacks receives the raw object, upcasted.
/// It is equivalent to doing:
/// ```dart
/// switch (sealedClass) {
///   case final Subclass value:
///     return ...;
///   case final Subclass2 value:
///     return ...;
/// }
/// ```

@optionalTypeArgs TResult map<TResult extends Object?>({required TResult Function( PqzAnonCustodyRecord_DepositPublic value)  depositPublic,required TResult Function( PqzAnonCustodyRecord_DepositHidden value)  depositHidden,required TResult Function( PqzAnonCustodyRecord_KemVersion value)  kemVersion,required TResult Function( PqzAnonCustodyRecord_Request value)  request,}){
final _that = this;
switch (_that) {
case PqzAnonCustodyRecord_DepositPublic():
return depositPublic(_that);case PqzAnonCustodyRecord_DepositHidden():
return depositHidden(_that);case PqzAnonCustodyRecord_KemVersion():
return kemVersion(_that);case PqzAnonCustodyRecord_Request():
return request(_that);}
}
/// A variant of `map` that fallback to returning `null`.
///
/// It is equivalent to doing:
/// ```dart
/// switch (sealedClass) {
///   case final Subclass value:
///     return ...;
///   case _:
///     return null;
/// }
/// ```

@optionalTypeArgs TResult? mapOrNull<TResult extends Object?>({TResult? Function( PqzAnonCustodyRecord_DepositPublic value)?  depositPublic,TResult? Function( PqzAnonCustodyRecord_DepositHidden value)?  depositHidden,TResult? Function( PqzAnonCustodyRecord_KemVersion value)?  kemVersion,TResult? Function( PqzAnonCustodyRecord_Request value)?  request,}){
final _that = this;
switch (_that) {
case PqzAnonCustodyRecord_DepositPublic() when depositPublic != null:
return depositPublic(_that);case PqzAnonCustodyRecord_DepositHidden() when depositHidden != null:
return depositHidden(_that);case PqzAnonCustodyRecord_KemVersion() when kemVersion != null:
return kemVersion(_that);case PqzAnonCustodyRecord_Request() when request != null:
return request(_that);case _:
  return null;

}
}
/// A variant of `when` that fallback to an `orElse` callback.
///
/// It is equivalent to doing:
/// ```dart
/// switch (sealedClass) {
///   case Subclass(:final field):
///     return ...;
///   case _:
///     return orElse();
/// }
/// ```

@optionalTypeArgs TResult maybeWhen<TResult extends Object?>({TResult Function( PqzAnonDepositPublic deposit)?  depositPublic,TResult Function( PqzAnonDepositHidden deposit)?  depositHidden,TResult Function( BigInt version,  String kemPk,  String kemPkHash)?  kemVersion,TResult Function( int seq,  BigInt kemVersion,  String kemPkHash,  int k,  String aK)?  request,required TResult orElse(),}) {final _that = this;
switch (_that) {
case PqzAnonCustodyRecord_DepositPublic() when depositPublic != null:
return depositPublic(_that.deposit);case PqzAnonCustodyRecord_DepositHidden() when depositHidden != null:
return depositHidden(_that.deposit);case PqzAnonCustodyRecord_KemVersion() when kemVersion != null:
return kemVersion(_that.version,_that.kemPk,_that.kemPkHash);case PqzAnonCustodyRecord_Request() when request != null:
return request(_that.seq,_that.kemVersion,_that.kemPkHash,_that.k,_that.aK);case _:
  return orElse();

}
}
/// A `switch`-like method, using callbacks.
///
/// As opposed to `map`, this offers destructuring.
/// It is equivalent to doing:
/// ```dart
/// switch (sealedClass) {
///   case Subclass(:final field):
///     return ...;
///   case Subclass2(:final field2):
///     return ...;
/// }
/// ```

@optionalTypeArgs TResult when<TResult extends Object?>({required TResult Function( PqzAnonDepositPublic deposit)  depositPublic,required TResult Function( PqzAnonDepositHidden deposit)  depositHidden,required TResult Function( BigInt version,  String kemPk,  String kemPkHash)  kemVersion,required TResult Function( int seq,  BigInt kemVersion,  String kemPkHash,  int k,  String aK)  request,}) {final _that = this;
switch (_that) {
case PqzAnonCustodyRecord_DepositPublic():
return depositPublic(_that.deposit);case PqzAnonCustodyRecord_DepositHidden():
return depositHidden(_that.deposit);case PqzAnonCustodyRecord_KemVersion():
return kemVersion(_that.version,_that.kemPk,_that.kemPkHash);case PqzAnonCustodyRecord_Request():
return request(_that.seq,_that.kemVersion,_that.kemPkHash,_that.k,_that.aK);}
}
/// A variant of `when` that fallback to returning `null`
///
/// It is equivalent to doing:
/// ```dart
/// switch (sealedClass) {
///   case Subclass(:final field):
///     return ...;
///   case _:
///     return null;
/// }
/// ```

@optionalTypeArgs TResult? whenOrNull<TResult extends Object?>({TResult? Function( PqzAnonDepositPublic deposit)?  depositPublic,TResult? Function( PqzAnonDepositHidden deposit)?  depositHidden,TResult? Function( BigInt version,  String kemPk,  String kemPkHash)?  kemVersion,TResult? Function( int seq,  BigInt kemVersion,  String kemPkHash,  int k,  String aK)?  request,}) {final _that = this;
switch (_that) {
case PqzAnonCustodyRecord_DepositPublic() when depositPublic != null:
return depositPublic(_that.deposit);case PqzAnonCustodyRecord_DepositHidden() when depositHidden != null:
return depositHidden(_that.deposit);case PqzAnonCustodyRecord_KemVersion() when kemVersion != null:
return kemVersion(_that.version,_that.kemPk,_that.kemPkHash);case PqzAnonCustodyRecord_Request() when request != null:
return request(_that.seq,_that.kemVersion,_that.kemPkHash,_that.k,_that.aK);case _:
  return null;

}
}

}

/// @nodoc


class PqzAnonCustodyRecord_DepositPublic extends PqzAnonCustodyRecord {
  const PqzAnonCustodyRecord_DepositPublic({required this.deposit}): super._();
  

 final  PqzAnonDepositPublic deposit;

/// Create a copy of PqzAnonCustodyRecord
/// with the given fields replaced by the non-null parameter values.
@JsonKey(includeFromJson: false, includeToJson: false)
@pragma('vm:prefer-inline')
$PqzAnonCustodyRecord_DepositPublicCopyWith<PqzAnonCustodyRecord_DepositPublic> get copyWith => _$PqzAnonCustodyRecord_DepositPublicCopyWithImpl<PqzAnonCustodyRecord_DepositPublic>(this, _$identity);



@override
bool operator ==(Object other) {
    return identical(this, other) || (other.runtimeType == runtimeType&&other is PqzAnonCustodyRecord_DepositPublic&&(identical(other.deposit, deposit) || other.deposit == deposit));
}


@override
int get hashCode {
    return Object.hash(runtimeType,deposit);
}

@override
String toString() {
    return 'PqzAnonCustodyRecord.depositPublic(deposit: $deposit)';
}


}

/// @nodoc
abstract mixin class $PqzAnonCustodyRecord_DepositPublicCopyWith<$Res> implements $PqzAnonCustodyRecordCopyWith<$Res> {
  factory $PqzAnonCustodyRecord_DepositPublicCopyWith(PqzAnonCustodyRecord_DepositPublic value, $Res Function(PqzAnonCustodyRecord_DepositPublic) _then) = _$PqzAnonCustodyRecord_DepositPublicCopyWithImpl;
@useResult
$Res call({
 PqzAnonDepositPublic deposit
});




}
/// @nodoc
class _$PqzAnonCustodyRecord_DepositPublicCopyWithImpl<$Res>
    implements $PqzAnonCustodyRecord_DepositPublicCopyWith<$Res> {
  _$PqzAnonCustodyRecord_DepositPublicCopyWithImpl(this._self, this._then);

  final PqzAnonCustodyRecord_DepositPublic _self;
  final $Res Function(PqzAnonCustodyRecord_DepositPublic) _then;

/// Create a copy of PqzAnonCustodyRecord
/// with the given fields replaced by the non-null parameter values.
@pragma('vm:prefer-inline') $Res call({Object? deposit = null,}) {
  return _then(PqzAnonCustodyRecord_DepositPublic(
deposit: null == deposit ? _self.deposit : deposit // ignore: cast_nullable_to_non_nullable
as PqzAnonDepositPublic,
  ));
}


}

/// @nodoc


class PqzAnonCustodyRecord_DepositHidden extends PqzAnonCustodyRecord {
  const PqzAnonCustodyRecord_DepositHidden({required this.deposit}): super._();
  

 final  PqzAnonDepositHidden deposit;

/// Create a copy of PqzAnonCustodyRecord
/// with the given fields replaced by the non-null parameter values.
@JsonKey(includeFromJson: false, includeToJson: false)
@pragma('vm:prefer-inline')
$PqzAnonCustodyRecord_DepositHiddenCopyWith<PqzAnonCustodyRecord_DepositHidden> get copyWith => _$PqzAnonCustodyRecord_DepositHiddenCopyWithImpl<PqzAnonCustodyRecord_DepositHidden>(this, _$identity);



@override
bool operator ==(Object other) {
    return identical(this, other) || (other.runtimeType == runtimeType&&other is PqzAnonCustodyRecord_DepositHidden&&(identical(other.deposit, deposit) || other.deposit == deposit));
}


@override
int get hashCode {
    return Object.hash(runtimeType,deposit);
}

@override
String toString() {
    return 'PqzAnonCustodyRecord.depositHidden(deposit: $deposit)';
}


}

/// @nodoc
abstract mixin class $PqzAnonCustodyRecord_DepositHiddenCopyWith<$Res> implements $PqzAnonCustodyRecordCopyWith<$Res> {
  factory $PqzAnonCustodyRecord_DepositHiddenCopyWith(PqzAnonCustodyRecord_DepositHidden value, $Res Function(PqzAnonCustodyRecord_DepositHidden) _then) = _$PqzAnonCustodyRecord_DepositHiddenCopyWithImpl;
@useResult
$Res call({
 PqzAnonDepositHidden deposit
});




}
/// @nodoc
class _$PqzAnonCustodyRecord_DepositHiddenCopyWithImpl<$Res>
    implements $PqzAnonCustodyRecord_DepositHiddenCopyWith<$Res> {
  _$PqzAnonCustodyRecord_DepositHiddenCopyWithImpl(this._self, this._then);

  final PqzAnonCustodyRecord_DepositHidden _self;
  final $Res Function(PqzAnonCustodyRecord_DepositHidden) _then;

/// Create a copy of PqzAnonCustodyRecord
/// with the given fields replaced by the non-null parameter values.
@pragma('vm:prefer-inline') $Res call({Object? deposit = null,}) {
  return _then(PqzAnonCustodyRecord_DepositHidden(
deposit: null == deposit ? _self.deposit : deposit // ignore: cast_nullable_to_non_nullable
as PqzAnonDepositHidden,
  ));
}


}

/// @nodoc


class PqzAnonCustodyRecord_KemVersion extends PqzAnonCustodyRecord {
  const PqzAnonCustodyRecord_KemVersion({required this.version, required this.kemPk, required this.kemPkHash}): super._();
  

 final  BigInt version;
 final  String kemPk;
 final  String kemPkHash;

/// Create a copy of PqzAnonCustodyRecord
/// with the given fields replaced by the non-null parameter values.
@JsonKey(includeFromJson: false, includeToJson: false)
@pragma('vm:prefer-inline')
$PqzAnonCustodyRecord_KemVersionCopyWith<PqzAnonCustodyRecord_KemVersion> get copyWith => _$PqzAnonCustodyRecord_KemVersionCopyWithImpl<PqzAnonCustodyRecord_KemVersion>(this, _$identity);



@override
bool operator ==(Object other) {
    return identical(this, other) || (other.runtimeType == runtimeType&&other is PqzAnonCustodyRecord_KemVersion&&(identical(other.version, version) || other.version == version)&&(identical(other.kemPk, kemPk) || other.kemPk == kemPk)&&(identical(other.kemPkHash, kemPkHash) || other.kemPkHash == kemPkHash));
}


@override
int get hashCode {
    return Object.hash(runtimeType,version,kemPk,kemPkHash);
}

@override
String toString() {
    return 'PqzAnonCustodyRecord.kemVersion(version: $version, kemPk: $kemPk, kemPkHash: $kemPkHash)';
}


}

/// @nodoc
abstract mixin class $PqzAnonCustodyRecord_KemVersionCopyWith<$Res> implements $PqzAnonCustodyRecordCopyWith<$Res> {
  factory $PqzAnonCustodyRecord_KemVersionCopyWith(PqzAnonCustodyRecord_KemVersion value, $Res Function(PqzAnonCustodyRecord_KemVersion) _then) = _$PqzAnonCustodyRecord_KemVersionCopyWithImpl;
@useResult
$Res call({
 BigInt version, String kemPk, String kemPkHash
});




}
/// @nodoc
class _$PqzAnonCustodyRecord_KemVersionCopyWithImpl<$Res>
    implements $PqzAnonCustodyRecord_KemVersionCopyWith<$Res> {
  _$PqzAnonCustodyRecord_KemVersionCopyWithImpl(this._self, this._then);

  final PqzAnonCustodyRecord_KemVersion _self;
  final $Res Function(PqzAnonCustodyRecord_KemVersion) _then;

/// Create a copy of PqzAnonCustodyRecord
/// with the given fields replaced by the non-null parameter values.
@pragma('vm:prefer-inline') $Res call({Object? version = null,Object? kemPk = null,Object? kemPkHash = null,}) {
  return _then(PqzAnonCustodyRecord_KemVersion(
version: null == version ? _self.version : version // ignore: cast_nullable_to_non_nullable
as BigInt,kemPk: null == kemPk ? _self.kemPk : kemPk // ignore: cast_nullable_to_non_nullable
as String,kemPkHash: null == kemPkHash ? _self.kemPkHash : kemPkHash // ignore: cast_nullable_to_non_nullable
as String,
  ));
}


}

/// @nodoc


class PqzAnonCustodyRecord_Request extends PqzAnonCustodyRecord {
  const PqzAnonCustodyRecord_Request({required this.seq, required this.kemVersion, required this.kemPkHash, required this.k, required this.aK}): super._();
  

 final  int seq;
 final  BigInt kemVersion;
/// the record's own word: the key's hash, or zero
 final  String kemPkHash;
 final  int k;
 final  String aK;

/// Create a copy of PqzAnonCustodyRecord
/// with the given fields replaced by the non-null parameter values.
@JsonKey(includeFromJson: false, includeToJson: false)
@pragma('vm:prefer-inline')
$PqzAnonCustodyRecord_RequestCopyWith<PqzAnonCustodyRecord_Request> get copyWith => _$PqzAnonCustodyRecord_RequestCopyWithImpl<PqzAnonCustodyRecord_Request>(this, _$identity);



@override
bool operator ==(Object other) {
    return identical(this, other) || (other.runtimeType == runtimeType&&other is PqzAnonCustodyRecord_Request&&(identical(other.seq, seq) || other.seq == seq)&&(identical(other.kemVersion, kemVersion) || other.kemVersion == kemVersion)&&(identical(other.kemPkHash, kemPkHash) || other.kemPkHash == kemPkHash)&&(identical(other.k, k) || other.k == k)&&(identical(other.aK, aK) || other.aK == aK));
}


@override
int get hashCode {
    return Object.hash(runtimeType,seq,kemVersion,kemPkHash,k,aK);
}

@override
String toString() {
    return 'PqzAnonCustodyRecord.request(seq: $seq, kemVersion: $kemVersion, kemPkHash: $kemPkHash, k: $k, aK: $aK)';
}


}

/// @nodoc
abstract mixin class $PqzAnonCustodyRecord_RequestCopyWith<$Res> implements $PqzAnonCustodyRecordCopyWith<$Res> {
  factory $PqzAnonCustodyRecord_RequestCopyWith(PqzAnonCustodyRecord_Request value, $Res Function(PqzAnonCustodyRecord_Request) _then) = _$PqzAnonCustodyRecord_RequestCopyWithImpl;
@useResult
$Res call({
 int seq, BigInt kemVersion, String kemPkHash, int k, String aK
});




}
/// @nodoc
class _$PqzAnonCustodyRecord_RequestCopyWithImpl<$Res>
    implements $PqzAnonCustodyRecord_RequestCopyWith<$Res> {
  _$PqzAnonCustodyRecord_RequestCopyWithImpl(this._self, this._then);

  final PqzAnonCustodyRecord_Request _self;
  final $Res Function(PqzAnonCustodyRecord_Request) _then;

/// Create a copy of PqzAnonCustodyRecord
/// with the given fields replaced by the non-null parameter values.
@pragma('vm:prefer-inline') $Res call({Object? seq = null,Object? kemVersion = null,Object? kemPkHash = null,Object? k = null,Object? aK = null,}) {
  return _then(PqzAnonCustodyRecord_Request(
seq: null == seq ? _self.seq : seq // ignore: cast_nullable_to_non_nullable
as int,kemVersion: null == kemVersion ? _self.kemVersion : kemVersion // ignore: cast_nullable_to_non_nullable
as BigInt,kemPkHash: null == kemPkHash ? _self.kemPkHash : kemPkHash // ignore: cast_nullable_to_non_nullable
as String,k: null == k ? _self.k : k // ignore: cast_nullable_to_non_nullable
as int,aK: null == aK ? _self.aK : aK // ignore: cast_nullable_to_non_nullable
as String,
  ));
}


}

/// @nodoc
mixin _$PqzAnonLinkAgain {





@override
bool operator ==(Object other) {
    return identical(this, other) || (other.runtimeType == runtimeType&&other is PqzAnonLinkAgain);
}


@override
int get hashCode => runtimeType.hashCode;

@override
String toString() {
    return 'PqzAnonLinkAgain()';
}


}

/// @nodoc
class $PqzAnonLinkAgainCopyWith<$Res>  {
$PqzAnonLinkAgainCopyWith(PqzAnonLinkAgain _, $Res Function(PqzAnonLinkAgain) __);
}


/// Adds pattern-matching-related methods to [PqzAnonLinkAgain].
extension PqzAnonLinkAgainPatterns on PqzAnonLinkAgain {
/// A variant of `map` that fallback to returning `orElse`.
///
/// It is equivalent to doing:
/// ```dart
/// switch (sealedClass) {
///   case final Subclass value:
///     return ...;
///   case _:
///     return orElse();
/// }
/// ```

@optionalTypeArgs TResult maybeMap<TResult extends Object?>({TResult Function( PqzAnonLinkAgain_Waits value)?  waits,TResult Function( PqzAnonLinkAgain_Ready value)?  ready,required TResult orElse(),}){
final _that = this;
switch (_that) {
case PqzAnonLinkAgain_Waits() when waits != null:
return waits(_that);case PqzAnonLinkAgain_Ready() when ready != null:
return ready(_that);case _:
  return orElse();

}
}
/// A `switch`-like method, using callbacks.
///
/// Callbacks receives the raw object, upcasted.
/// It is equivalent to doing:
/// ```dart
/// switch (sealedClass) {
///   case final Subclass value:
///     return ...;
///   case final Subclass2 value:
///     return ...;
/// }
/// ```

@optionalTypeArgs TResult map<TResult extends Object?>({required TResult Function( PqzAnonLinkAgain_Waits value)  waits,required TResult Function( PqzAnonLinkAgain_Ready value)  ready,}){
final _that = this;
switch (_that) {
case PqzAnonLinkAgain_Waits():
return waits(_that);case PqzAnonLinkAgain_Ready():
return ready(_that);}
}
/// A variant of `map` that fallback to returning `null`.
///
/// It is equivalent to doing:
/// ```dart
/// switch (sealedClass) {
///   case final Subclass value:
///     return ...;
///   case _:
///     return null;
/// }
/// ```

@optionalTypeArgs TResult? mapOrNull<TResult extends Object?>({TResult? Function( PqzAnonLinkAgain_Waits value)?  waits,TResult? Function( PqzAnonLinkAgain_Ready value)?  ready,}){
final _that = this;
switch (_that) {
case PqzAnonLinkAgain_Waits() when waits != null:
return waits(_that);case PqzAnonLinkAgain_Ready() when ready != null:
return ready(_that);case _:
  return null;

}
}
/// A variant of `when` that fallback to an `orElse` callback.
///
/// It is equivalent to doing:
/// ```dart
/// switch (sealedClass) {
///   case Subclass(:final field):
///     return ...;
///   case _:
///     return orElse();
/// }
/// ```

@optionalTypeArgs TResult maybeWhen<TResult extends Object?>({TResult Function()?  waits,TResult Function( ArcPqzAnonLinkReview review)?  ready,required TResult orElse(),}) {final _that = this;
switch (_that) {
case PqzAnonLinkAgain_Waits() when waits != null:
return waits();case PqzAnonLinkAgain_Ready() when ready != null:
return ready(_that.review);case _:
  return orElse();

}
}
/// A `switch`-like method, using callbacks.
///
/// As opposed to `map`, this offers destructuring.
/// It is equivalent to doing:
/// ```dart
/// switch (sealedClass) {
///   case Subclass(:final field):
///     return ...;
///   case Subclass2(:final field2):
///     return ...;
/// }
/// ```

@optionalTypeArgs TResult when<TResult extends Object?>({required TResult Function()  waits,required TResult Function( ArcPqzAnonLinkReview review)  ready,}) {final _that = this;
switch (_that) {
case PqzAnonLinkAgain_Waits():
return waits();case PqzAnonLinkAgain_Ready():
return ready(_that.review);}
}
/// A variant of `when` that fallback to returning `null`
///
/// It is equivalent to doing:
/// ```dart
/// switch (sealedClass) {
///   case Subclass(:final field):
///     return ...;
///   case _:
///     return null;
/// }
/// ```

@optionalTypeArgs TResult? whenOrNull<TResult extends Object?>({TResult? Function()?  waits,TResult? Function( ArcPqzAnonLinkReview review)?  ready,}) {final _that = this;
switch (_that) {
case PqzAnonLinkAgain_Waits() when waits != null:
return waits();case PqzAnonLinkAgain_Ready() when ready != null:
return ready(_that.review);case _:
  return null;

}
}

}

/// @nodoc


class PqzAnonLinkAgain_Waits extends PqzAnonLinkAgain {
  const PqzAnonLinkAgain_Waits(): super._();
  






@override
bool operator ==(Object other) {
    return identical(this, other) || (other.runtimeType == runtimeType&&other is PqzAnonLinkAgain_Waits);
}


@override
int get hashCode => runtimeType.hashCode;

@override
String toString() {
    return 'PqzAnonLinkAgain.waits()';
}


}




/// @nodoc


class PqzAnonLinkAgain_Ready extends PqzAnonLinkAgain {
  const PqzAnonLinkAgain_Ready({required this.review}): super._();
  

 final  ArcPqzAnonLinkReview review;

/// Create a copy of PqzAnonLinkAgain
/// with the given fields replaced by the non-null parameter values.
@JsonKey(includeFromJson: false, includeToJson: false)
@pragma('vm:prefer-inline')
$PqzAnonLinkAgain_ReadyCopyWith<PqzAnonLinkAgain_Ready> get copyWith => _$PqzAnonLinkAgain_ReadyCopyWithImpl<PqzAnonLinkAgain_Ready>(this, _$identity);



@override
bool operator ==(Object other) {
    return identical(this, other) || (other.runtimeType == runtimeType&&other is PqzAnonLinkAgain_Ready&&(identical(other.review, review) || other.review == review));
}


@override
int get hashCode {
    return Object.hash(runtimeType,review);
}

@override
String toString() {
    return 'PqzAnonLinkAgain.ready(review: $review)';
}


}

/// @nodoc
abstract mixin class $PqzAnonLinkAgain_ReadyCopyWith<$Res> implements $PqzAnonLinkAgainCopyWith<$Res> {
  factory $PqzAnonLinkAgain_ReadyCopyWith(PqzAnonLinkAgain_Ready value, $Res Function(PqzAnonLinkAgain_Ready) _then) = _$PqzAnonLinkAgain_ReadyCopyWithImpl;
@useResult
$Res call({
 ArcPqzAnonLinkReview review
});




}
/// @nodoc
class _$PqzAnonLinkAgain_ReadyCopyWithImpl<$Res>
    implements $PqzAnonLinkAgain_ReadyCopyWith<$Res> {
  _$PqzAnonLinkAgain_ReadyCopyWithImpl(this._self, this._then);

  final PqzAnonLinkAgain_Ready _self;
  final $Res Function(PqzAnonLinkAgain_Ready) _then;

/// Create a copy of PqzAnonLinkAgain
/// with the given fields replaced by the non-null parameter values.
@pragma('vm:prefer-inline') $Res call({Object? review = null,}) {
  return _then(PqzAnonLinkAgain_Ready(
review: null == review ? _self.review : review // ignore: cast_nullable_to_non_nullable
as ArcPqzAnonLinkReview,
  ));
}


}

/// @nodoc
mixin _$PqzAnonNoteId {





@override
bool operator ==(Object other) {
    return identical(this, other) || (other.runtimeType == runtimeType&&other is PqzAnonNoteId);
}


@override
int get hashCode => runtimeType.hashCode;

@override
String toString() {
    return 'PqzAnonNoteId()';
}


}

/// @nodoc
class $PqzAnonNoteIdCopyWith<$Res>  {
$PqzAnonNoteIdCopyWith(PqzAnonNoteId _, $Res Function(PqzAnonNoteId) __);
}


/// Adds pattern-matching-related methods to [PqzAnonNoteId].
extension PqzAnonNoteIdPatterns on PqzAnonNoteId {
/// A variant of `map` that fallback to returning `orElse`.
///
/// It is equivalent to doing:
/// ```dart
/// switch (sealedClass) {
///   case final Subclass value:
///     return ...;
///   case _:
///     return orElse();
/// }
/// ```

@optionalTypeArgs TResult maybeMap<TResult extends Object?>({TResult Function( PqzAnonNoteId_Deposit value)?  deposit,TResult Function( PqzAnonNoteId_Leaf value)?  leaf,required TResult orElse(),}){
final _that = this;
switch (_that) {
case PqzAnonNoteId_Deposit() when deposit != null:
return deposit(_that);case PqzAnonNoteId_Leaf() when leaf != null:
return leaf(_that);case _:
  return orElse();

}
}
/// A `switch`-like method, using callbacks.
///
/// Callbacks receives the raw object, upcasted.
/// It is equivalent to doing:
/// ```dart
/// switch (sealedClass) {
///   case final Subclass value:
///     return ...;
///   case final Subclass2 value:
///     return ...;
/// }
/// ```

@optionalTypeArgs TResult map<TResult extends Object?>({required TResult Function( PqzAnonNoteId_Deposit value)  deposit,required TResult Function( PqzAnonNoteId_Leaf value)  leaf,}){
final _that = this;
switch (_that) {
case PqzAnonNoteId_Deposit():
return deposit(_that);case PqzAnonNoteId_Leaf():
return leaf(_that);}
}
/// A variant of `map` that fallback to returning `null`.
///
/// It is equivalent to doing:
/// ```dart
/// switch (sealedClass) {
///   case final Subclass value:
///     return ...;
///   case _:
///     return null;
/// }
/// ```

@optionalTypeArgs TResult? mapOrNull<TResult extends Object?>({TResult? Function( PqzAnonNoteId_Deposit value)?  deposit,TResult? Function( PqzAnonNoteId_Leaf value)?  leaf,}){
final _that = this;
switch (_that) {
case PqzAnonNoteId_Deposit() when deposit != null:
return deposit(_that);case PqzAnonNoteId_Leaf() when leaf != null:
return leaf(_that);case _:
  return null;

}
}
/// A variant of `when` that fallback to an `orElse` callback.
///
/// It is equivalent to doing:
/// ```dart
/// switch (sealedClass) {
///   case Subclass(:final field):
///     return ...;
///   case _:
///     return orElse();
/// }
/// ```

@optionalTypeArgs TResult maybeWhen<TResult extends Object?>({TResult Function( BigInt depositNo)?  deposit,TResult Function( int index)?  leaf,required TResult orElse(),}) {final _that = this;
switch (_that) {
case PqzAnonNoteId_Deposit() when deposit != null:
return deposit(_that.depositNo);case PqzAnonNoteId_Leaf() when leaf != null:
return leaf(_that.index);case _:
  return orElse();

}
}
/// A `switch`-like method, using callbacks.
///
/// As opposed to `map`, this offers destructuring.
/// It is equivalent to doing:
/// ```dart
/// switch (sealedClass) {
///   case Subclass(:final field):
///     return ...;
///   case Subclass2(:final field2):
///     return ...;
/// }
/// ```

@optionalTypeArgs TResult when<TResult extends Object?>({required TResult Function( BigInt depositNo)  deposit,required TResult Function( int index)  leaf,}) {final _that = this;
switch (_that) {
case PqzAnonNoteId_Deposit():
return deposit(_that.depositNo);case PqzAnonNoteId_Leaf():
return leaf(_that.index);}
}
/// A variant of `when` that fallback to returning `null`
///
/// It is equivalent to doing:
/// ```dart
/// switch (sealedClass) {
///   case Subclass(:final field):
///     return ...;
///   case _:
///     return null;
/// }
/// ```

@optionalTypeArgs TResult? whenOrNull<TResult extends Object?>({TResult? Function( BigInt depositNo)?  deposit,TResult? Function( int index)?  leaf,}) {final _that = this;
switch (_that) {
case PqzAnonNoteId_Deposit() when deposit != null:
return deposit(_that.depositNo);case PqzAnonNoteId_Leaf() when leaf != null:
return leaf(_that.index);case _:
  return null;

}
}

}

/// @nodoc


class PqzAnonNoteId_Deposit extends PqzAnonNoteId {
  const PqzAnonNoteId_Deposit({required this.depositNo}): super._();
  

 final  BigInt depositNo;

/// Create a copy of PqzAnonNoteId
/// with the given fields replaced by the non-null parameter values.
@JsonKey(includeFromJson: false, includeToJson: false)
@pragma('vm:prefer-inline')
$PqzAnonNoteId_DepositCopyWith<PqzAnonNoteId_Deposit> get copyWith => _$PqzAnonNoteId_DepositCopyWithImpl<PqzAnonNoteId_Deposit>(this, _$identity);



@override
bool operator ==(Object other) {
    return identical(this, other) || (other.runtimeType == runtimeType&&other is PqzAnonNoteId_Deposit&&(identical(other.depositNo, depositNo) || other.depositNo == depositNo));
}


@override
int get hashCode {
    return Object.hash(runtimeType,depositNo);
}

@override
String toString() {
    return 'PqzAnonNoteId.deposit(depositNo: $depositNo)';
}


}

/// @nodoc
abstract mixin class $PqzAnonNoteId_DepositCopyWith<$Res> implements $PqzAnonNoteIdCopyWith<$Res> {
  factory $PqzAnonNoteId_DepositCopyWith(PqzAnonNoteId_Deposit value, $Res Function(PqzAnonNoteId_Deposit) _then) = _$PqzAnonNoteId_DepositCopyWithImpl;
@useResult
$Res call({
 BigInt depositNo
});




}
/// @nodoc
class _$PqzAnonNoteId_DepositCopyWithImpl<$Res>
    implements $PqzAnonNoteId_DepositCopyWith<$Res> {
  _$PqzAnonNoteId_DepositCopyWithImpl(this._self, this._then);

  final PqzAnonNoteId_Deposit _self;
  final $Res Function(PqzAnonNoteId_Deposit) _then;

/// Create a copy of PqzAnonNoteId
/// with the given fields replaced by the non-null parameter values.
@pragma('vm:prefer-inline') $Res call({Object? depositNo = null,}) {
  return _then(PqzAnonNoteId_Deposit(
depositNo: null == depositNo ? _self.depositNo : depositNo // ignore: cast_nullable_to_non_nullable
as BigInt,
  ));
}


}

/// @nodoc


class PqzAnonNoteId_Leaf extends PqzAnonNoteId {
  const PqzAnonNoteId_Leaf({required this.index}): super._();
  

 final  int index;

/// Create a copy of PqzAnonNoteId
/// with the given fields replaced by the non-null parameter values.
@JsonKey(includeFromJson: false, includeToJson: false)
@pragma('vm:prefer-inline')
$PqzAnonNoteId_LeafCopyWith<PqzAnonNoteId_Leaf> get copyWith => _$PqzAnonNoteId_LeafCopyWithImpl<PqzAnonNoteId_Leaf>(this, _$identity);



@override
bool operator ==(Object other) {
    return identical(this, other) || (other.runtimeType == runtimeType&&other is PqzAnonNoteId_Leaf&&(identical(other.index, index) || other.index == index));
}


@override
int get hashCode {
    return Object.hash(runtimeType,index);
}

@override
String toString() {
    return 'PqzAnonNoteId.leaf(index: $index)';
}


}

/// @nodoc
abstract mixin class $PqzAnonNoteId_LeafCopyWith<$Res> implements $PqzAnonNoteIdCopyWith<$Res> {
  factory $PqzAnonNoteId_LeafCopyWith(PqzAnonNoteId_Leaf value, $Res Function(PqzAnonNoteId_Leaf) _then) = _$PqzAnonNoteId_LeafCopyWithImpl;
@useResult
$Res call({
 int index
});




}
/// @nodoc
class _$PqzAnonNoteId_LeafCopyWithImpl<$Res>
    implements $PqzAnonNoteId_LeafCopyWith<$Res> {
  _$PqzAnonNoteId_LeafCopyWithImpl(this._self, this._then);

  final PqzAnonNoteId_Leaf _self;
  final $Res Function(PqzAnonNoteId_Leaf) _then;

/// Create a copy of PqzAnonNoteId
/// with the given fields replaced by the non-null parameter values.
@pragma('vm:prefer-inline') $Res call({Object? index = null,}) {
  return _then(PqzAnonNoteId_Leaf(
index: null == index ? _self.index : index // ignore: cast_nullable_to_non_nullable
as int,
  ));
}


}

/// @nodoc
mixin _$PqzAnonOwed {





@override
bool operator ==(Object other) {
    return identical(this, other) || (other.runtimeType == runtimeType&&other is PqzAnonOwed);
}


@override
int get hashCode => runtimeType.hashCode;

@override
String toString() {
    return 'PqzAnonOwed()';
}


}

/// @nodoc
class $PqzAnonOwedCopyWith<$Res>  {
$PqzAnonOwedCopyWith(PqzAnonOwed _, $Res Function(PqzAnonOwed) __);
}


/// Adds pattern-matching-related methods to [PqzAnonOwed].
extension PqzAnonOwedPatterns on PqzAnonOwed {
/// A variant of `map` that fallback to returning `orElse`.
///
/// It is equivalent to doing:
/// ```dart
/// switch (sealedClass) {
///   case final Subclass value:
///     return ...;
///   case _:
///     return orElse();
/// }
/// ```

@optionalTypeArgs TResult maybeMap<TResult extends Object?>({TResult Function( PqzAnonOwed_Landed value)?  landed,TResult Function( PqzAnonOwed_Waits value)?  waits,TResult Function( PqzAnonOwed_FeeBelowEveryQuote value)?  feeBelowEveryQuote,TResult Function( PqzAnonOwed_Ready value)?  ready,required TResult orElse(),}){
final _that = this;
switch (_that) {
case PqzAnonOwed_Landed() when landed != null:
return landed(_that);case PqzAnonOwed_Waits() when waits != null:
return waits(_that);case PqzAnonOwed_FeeBelowEveryQuote() when feeBelowEveryQuote != null:
return feeBelowEveryQuote(_that);case PqzAnonOwed_Ready() when ready != null:
return ready(_that);case _:
  return orElse();

}
}
/// A `switch`-like method, using callbacks.
///
/// Callbacks receives the raw object, upcasted.
/// It is equivalent to doing:
/// ```dart
/// switch (sealedClass) {
///   case final Subclass value:
///     return ...;
///   case final Subclass2 value:
///     return ...;
/// }
/// ```

@optionalTypeArgs TResult map<TResult extends Object?>({required TResult Function( PqzAnonOwed_Landed value)  landed,required TResult Function( PqzAnonOwed_Waits value)  waits,required TResult Function( PqzAnonOwed_FeeBelowEveryQuote value)  feeBelowEveryQuote,required TResult Function( PqzAnonOwed_Ready value)  ready,}){
final _that = this;
switch (_that) {
case PqzAnonOwed_Landed():
return landed(_that);case PqzAnonOwed_Waits():
return waits(_that);case PqzAnonOwed_FeeBelowEveryQuote():
return feeBelowEveryQuote(_that);case PqzAnonOwed_Ready():
return ready(_that);}
}
/// A variant of `map` that fallback to returning `null`.
///
/// It is equivalent to doing:
/// ```dart
/// switch (sealedClass) {
///   case final Subclass value:
///     return ...;
///   case _:
///     return null;
/// }
/// ```

@optionalTypeArgs TResult? mapOrNull<TResult extends Object?>({TResult? Function( PqzAnonOwed_Landed value)?  landed,TResult? Function( PqzAnonOwed_Waits value)?  waits,TResult? Function( PqzAnonOwed_FeeBelowEveryQuote value)?  feeBelowEveryQuote,TResult? Function( PqzAnonOwed_Ready value)?  ready,}){
final _that = this;
switch (_that) {
case PqzAnonOwed_Landed() when landed != null:
return landed(_that);case PqzAnonOwed_Waits() when waits != null:
return waits(_that);case PqzAnonOwed_FeeBelowEveryQuote() when feeBelowEveryQuote != null:
return feeBelowEveryQuote(_that);case PqzAnonOwed_Ready() when ready != null:
return ready(_that);case _:
  return null;

}
}
/// A variant of `when` that fallback to an `orElse` callback.
///
/// It is equivalent to doing:
/// ```dart
/// switch (sealedClass) {
///   case Subclass(:final field):
///     return ...;
///   case _:
///     return orElse();
/// }
/// ```

@optionalTypeArgs TResult maybeWhen<TResult extends Object?>({TResult Function()?  landed,TResult Function()?  waits,TResult Function( List<PqzAnonOwedExit> exits)?  feeBelowEveryQuote,TResult Function( ArcPrepared prepared)?  ready,required TResult orElse(),}) {final _that = this;
switch (_that) {
case PqzAnonOwed_Landed() when landed != null:
return landed();case PqzAnonOwed_Waits() when waits != null:
return waits();case PqzAnonOwed_FeeBelowEveryQuote() when feeBelowEveryQuote != null:
return feeBelowEveryQuote(_that.exits);case PqzAnonOwed_Ready() when ready != null:
return ready(_that.prepared);case _:
  return orElse();

}
}
/// A `switch`-like method, using callbacks.
///
/// As opposed to `map`, this offers destructuring.
/// It is equivalent to doing:
/// ```dart
/// switch (sealedClass) {
///   case Subclass(:final field):
///     return ...;
///   case Subclass2(:final field2):
///     return ...;
/// }
/// ```

@optionalTypeArgs TResult when<TResult extends Object?>({required TResult Function()  landed,required TResult Function()  waits,required TResult Function( List<PqzAnonOwedExit> exits)  feeBelowEveryQuote,required TResult Function( ArcPrepared prepared)  ready,}) {final _that = this;
switch (_that) {
case PqzAnonOwed_Landed():
return landed();case PqzAnonOwed_Waits():
return waits();case PqzAnonOwed_FeeBelowEveryQuote():
return feeBelowEveryQuote(_that.exits);case PqzAnonOwed_Ready():
return ready(_that.prepared);}
}
/// A variant of `when` that fallback to returning `null`
///
/// It is equivalent to doing:
/// ```dart
/// switch (sealedClass) {
///   case Subclass(:final field):
///     return ...;
///   case _:
///     return null;
/// }
/// ```

@optionalTypeArgs TResult? whenOrNull<TResult extends Object?>({TResult? Function()?  landed,TResult? Function()?  waits,TResult? Function( List<PqzAnonOwedExit> exits)?  feeBelowEveryQuote,TResult? Function( ArcPrepared prepared)?  ready,}) {final _that = this;
switch (_that) {
case PqzAnonOwed_Landed() when landed != null:
return landed();case PqzAnonOwed_Waits() when waits != null:
return waits();case PqzAnonOwed_FeeBelowEveryQuote() when feeBelowEveryQuote != null:
return feeBelowEveryQuote(_that.exits);case PqzAnonOwed_Ready() when ready != null:
return ready(_that.prepared);case _:
  return null;

}
}

}

/// @nodoc


class PqzAnonOwed_Landed extends PqzAnonOwed {
  const PqzAnonOwed_Landed(): super._();
  






@override
bool operator ==(Object other) {
    return identical(this, other) || (other.runtimeType == runtimeType&&other is PqzAnonOwed_Landed);
}


@override
int get hashCode => runtimeType.hashCode;

@override
String toString() {
    return 'PqzAnonOwed.landed()';
}


}




/// @nodoc


class PqzAnonOwed_Waits extends PqzAnonOwed {
  const PqzAnonOwed_Waits(): super._();
  






@override
bool operator ==(Object other) {
    return identical(this, other) || (other.runtimeType == runtimeType&&other is PqzAnonOwed_Waits);
}


@override
int get hashCode => runtimeType.hashCode;

@override
String toString() {
    return 'PqzAnonOwed.waits()';
}


}




/// @nodoc


class PqzAnonOwed_FeeBelowEveryQuote extends PqzAnonOwed {
  const PqzAnonOwed_FeeBelowEveryQuote({required  List<PqzAnonOwedExit> exits}): _exits = exits,super._();
  

 final  List<PqzAnonOwedExit> _exits;
 List<PqzAnonOwedExit> get exits {
  if (_exits is EqualUnmodifiableListView) return _exits;
  // ignore: implicit_dynamic_type
  return EqualUnmodifiableListView(_exits);
}


/// Create a copy of PqzAnonOwed
/// with the given fields replaced by the non-null parameter values.
@JsonKey(includeFromJson: false, includeToJson: false)
@pragma('vm:prefer-inline')
$PqzAnonOwed_FeeBelowEveryQuoteCopyWith<PqzAnonOwed_FeeBelowEveryQuote> get copyWith => _$PqzAnonOwed_FeeBelowEveryQuoteCopyWithImpl<PqzAnonOwed_FeeBelowEveryQuote>(this, _$identity);



@override
bool operator ==(Object other) {
    return identical(this, other) || (other.runtimeType == runtimeType&&other is PqzAnonOwed_FeeBelowEveryQuote&&const DeepCollectionEquality().equals(other.exits, _exits));
}


@override
int get hashCode {
    return Object.hash(runtimeType,const DeepCollectionEquality().hash(_exits));
}

@override
String toString() {
    return 'PqzAnonOwed.feeBelowEveryQuote(exits: $exits)';
}


}

/// @nodoc
abstract mixin class $PqzAnonOwed_FeeBelowEveryQuoteCopyWith<$Res> implements $PqzAnonOwedCopyWith<$Res> {
  factory $PqzAnonOwed_FeeBelowEveryQuoteCopyWith(PqzAnonOwed_FeeBelowEveryQuote value, $Res Function(PqzAnonOwed_FeeBelowEveryQuote) _then) = _$PqzAnonOwed_FeeBelowEveryQuoteCopyWithImpl;
@useResult
$Res call({
 List<PqzAnonOwedExit> exits
});




}
/// @nodoc
class _$PqzAnonOwed_FeeBelowEveryQuoteCopyWithImpl<$Res>
    implements $PqzAnonOwed_FeeBelowEveryQuoteCopyWith<$Res> {
  _$PqzAnonOwed_FeeBelowEveryQuoteCopyWithImpl(this._self, this._then);

  final PqzAnonOwed_FeeBelowEveryQuote _self;
  final $Res Function(PqzAnonOwed_FeeBelowEveryQuote) _then;

/// Create a copy of PqzAnonOwed
/// with the given fields replaced by the non-null parameter values.
@pragma('vm:prefer-inline') $Res call({Object? exits = null,}) {
  return _then(PqzAnonOwed_FeeBelowEveryQuote(
exits: null == exits ? _self._exits : exits // ignore: cast_nullable_to_non_nullable
as List<PqzAnonOwedExit>,
  ));
}


}

/// @nodoc


class PqzAnonOwed_Ready extends PqzAnonOwed {
  const PqzAnonOwed_Ready({required this.prepared}): super._();
  

 final  ArcPrepared prepared;

/// Create a copy of PqzAnonOwed
/// with the given fields replaced by the non-null parameter values.
@JsonKey(includeFromJson: false, includeToJson: false)
@pragma('vm:prefer-inline')
$PqzAnonOwed_ReadyCopyWith<PqzAnonOwed_Ready> get copyWith => _$PqzAnonOwed_ReadyCopyWithImpl<PqzAnonOwed_Ready>(this, _$identity);



@override
bool operator ==(Object other) {
    return identical(this, other) || (other.runtimeType == runtimeType&&other is PqzAnonOwed_Ready&&(identical(other.prepared, prepared) || other.prepared == prepared));
}


@override
int get hashCode {
    return Object.hash(runtimeType,prepared);
}

@override
String toString() {
    return 'PqzAnonOwed.ready(prepared: $prepared)';
}


}

/// @nodoc
abstract mixin class $PqzAnonOwed_ReadyCopyWith<$Res> implements $PqzAnonOwedCopyWith<$Res> {
  factory $PqzAnonOwed_ReadyCopyWith(PqzAnonOwed_Ready value, $Res Function(PqzAnonOwed_Ready) _then) = _$PqzAnonOwed_ReadyCopyWithImpl;
@useResult
$Res call({
 ArcPrepared prepared
});




}
/// @nodoc
class _$PqzAnonOwed_ReadyCopyWithImpl<$Res>
    implements $PqzAnonOwed_ReadyCopyWith<$Res> {
  _$PqzAnonOwed_ReadyCopyWithImpl(this._self, this._then);

  final PqzAnonOwed_Ready _self;
  final $Res Function(PqzAnonOwed_Ready) _then;

/// Create a copy of PqzAnonOwed
/// with the given fields replaced by the non-null parameter values.
@pragma('vm:prefer-inline') $Res call({Object? prepared = null,}) {
  return _then(PqzAnonOwed_Ready(
prepared: null == prepared ? _self.prepared : prepared // ignore: cast_nullable_to_non_nullable
as ArcPrepared,
  ));
}


}

/// @nodoc
mixin _$PqzAnonOwedBy {





@override
bool operator ==(Object other) {
    return identical(this, other) || (other.runtimeType == runtimeType&&other is PqzAnonOwedBy);
}


@override
int get hashCode => runtimeType.hashCode;

@override
String toString() {
    return 'PqzAnonOwedBy()';
}


}

/// @nodoc
class $PqzAnonOwedByCopyWith<$Res>  {
$PqzAnonOwedByCopyWith(PqzAnonOwedBy _, $Res Function(PqzAnonOwedBy) __);
}


/// Adds pattern-matching-related methods to [PqzAnonOwedBy].
extension PqzAnonOwedByPatterns on PqzAnonOwedBy {
/// A variant of `map` that fallback to returning `orElse`.
///
/// It is equivalent to doing:
/// ```dart
/// switch (sealedClass) {
///   case final Subclass value:
///     return ...;
///   case _:
///     return orElse();
/// }
/// ```

@optionalTypeArgs TResult maybeMap<TResult extends Object?>({TResult Function( PqzAnonOwedBy_Relayer value)?  relayer,TResult Function( PqzAnonOwedBy_Anyone value)?  anyone,TResult Function( PqzAnonOwedBy_Own value)?  own,required TResult orElse(),}){
final _that = this;
switch (_that) {
case PqzAnonOwedBy_Relayer() when relayer != null:
return relayer(_that);case PqzAnonOwedBy_Anyone() when anyone != null:
return anyone(_that);case PqzAnonOwedBy_Own() when own != null:
return own(_that);case _:
  return orElse();

}
}
/// A `switch`-like method, using callbacks.
///
/// Callbacks receives the raw object, upcasted.
/// It is equivalent to doing:
/// ```dart
/// switch (sealedClass) {
///   case final Subclass value:
///     return ...;
///   case final Subclass2 value:
///     return ...;
/// }
/// ```

@optionalTypeArgs TResult map<TResult extends Object?>({required TResult Function( PqzAnonOwedBy_Relayer value)  relayer,required TResult Function( PqzAnonOwedBy_Anyone value)  anyone,required TResult Function( PqzAnonOwedBy_Own value)  own,}){
final _that = this;
switch (_that) {
case PqzAnonOwedBy_Relayer():
return relayer(_that);case PqzAnonOwedBy_Anyone():
return anyone(_that);case PqzAnonOwedBy_Own():
return own(_that);}
}
/// A variant of `map` that fallback to returning `null`.
///
/// It is equivalent to doing:
/// ```dart
/// switch (sealedClass) {
///   case final Subclass value:
///     return ...;
///   case _:
///     return null;
/// }
/// ```

@optionalTypeArgs TResult? mapOrNull<TResult extends Object?>({TResult? Function( PqzAnonOwedBy_Relayer value)?  relayer,TResult? Function( PqzAnonOwedBy_Anyone value)?  anyone,TResult? Function( PqzAnonOwedBy_Own value)?  own,}){
final _that = this;
switch (_that) {
case PqzAnonOwedBy_Relayer() when relayer != null:
return relayer(_that);case PqzAnonOwedBy_Anyone() when anyone != null:
return anyone(_that);case PqzAnonOwedBy_Own() when own != null:
return own(_that);case _:
  return null;

}
}
/// A variant of `when` that fallback to an `orElse` callback.
///
/// It is equivalent to doing:
/// ```dart
/// switch (sealedClass) {
///   case Subclass(:final field):
///     return ...;
///   case _:
///     return orElse();
/// }
/// ```

@optionalTypeArgs TResult maybeWhen<TResult extends Object?>({TResult Function()?  relayer,TResult Function( bool linked,  String? feeRecipient)?  anyone,TResult Function( String account,  bool linked,  String? feeRecipient)?  own,required TResult orElse(),}) {final _that = this;
switch (_that) {
case PqzAnonOwedBy_Relayer() when relayer != null:
return relayer();case PqzAnonOwedBy_Anyone() when anyone != null:
return anyone(_that.linked,_that.feeRecipient);case PqzAnonOwedBy_Own() when own != null:
return own(_that.account,_that.linked,_that.feeRecipient);case _:
  return orElse();

}
}
/// A `switch`-like method, using callbacks.
///
/// As opposed to `map`, this offers destructuring.
/// It is equivalent to doing:
/// ```dart
/// switch (sealedClass) {
///   case Subclass(:final field):
///     return ...;
///   case Subclass2(:final field2):
///     return ...;
/// }
/// ```

@optionalTypeArgs TResult when<TResult extends Object?>({required TResult Function()  relayer,required TResult Function( bool linked,  String? feeRecipient)  anyone,required TResult Function( String account,  bool linked,  String? feeRecipient)  own,}) {final _that = this;
switch (_that) {
case PqzAnonOwedBy_Relayer():
return relayer();case PqzAnonOwedBy_Anyone():
return anyone(_that.linked,_that.feeRecipient);case PqzAnonOwedBy_Own():
return own(_that.account,_that.linked,_that.feeRecipient);}
}
/// A variant of `when` that fallback to returning `null`
///
/// It is equivalent to doing:
/// ```dart
/// switch (sealedClass) {
///   case Subclass(:final field):
///     return ...;
///   case _:
///     return null;
/// }
/// ```

@optionalTypeArgs TResult? whenOrNull<TResult extends Object?>({TResult? Function()?  relayer,TResult? Function( bool linked,  String? feeRecipient)?  anyone,TResult? Function( String account,  bool linked,  String? feeRecipient)?  own,}) {final _that = this;
switch (_that) {
case PqzAnonOwedBy_Relayer() when relayer != null:
return relayer();case PqzAnonOwedBy_Anyone() when anyone != null:
return anyone(_that.linked,_that.feeRecipient);case PqzAnonOwedBy_Own() when own != null:
return own(_that.account,_that.linked,_that.feeRecipient);case _:
  return null;

}
}

}

/// @nodoc


class PqzAnonOwedBy_Relayer extends PqzAnonOwedBy {
  const PqzAnonOwedBy_Relayer(): super._();
  






@override
bool operator ==(Object other) {
    return identical(this, other) || (other.runtimeType == runtimeType&&other is PqzAnonOwedBy_Relayer);
}


@override
int get hashCode => runtimeType.hashCode;

@override
String toString() {
    return 'PqzAnonOwedBy.relayer()';
}


}




/// @nodoc


class PqzAnonOwedBy_Anyone extends PqzAnonOwedBy {
  const PqzAnonOwedBy_Anyone({required this.linked, this.feeRecipient}): super._();
  

 final  bool linked;
 final  String? feeRecipient;

/// Create a copy of PqzAnonOwedBy
/// with the given fields replaced by the non-null parameter values.
@JsonKey(includeFromJson: false, includeToJson: false)
@pragma('vm:prefer-inline')
$PqzAnonOwedBy_AnyoneCopyWith<PqzAnonOwedBy_Anyone> get copyWith => _$PqzAnonOwedBy_AnyoneCopyWithImpl<PqzAnonOwedBy_Anyone>(this, _$identity);



@override
bool operator ==(Object other) {
    return identical(this, other) || (other.runtimeType == runtimeType&&other is PqzAnonOwedBy_Anyone&&(identical(other.linked, linked) || other.linked == linked)&&(identical(other.feeRecipient, feeRecipient) || other.feeRecipient == feeRecipient));
}


@override
int get hashCode {
    return Object.hash(runtimeType,linked,feeRecipient);
}

@override
String toString() {
    return 'PqzAnonOwedBy.anyone(linked: $linked, feeRecipient: $feeRecipient)';
}


}

/// @nodoc
abstract mixin class $PqzAnonOwedBy_AnyoneCopyWith<$Res> implements $PqzAnonOwedByCopyWith<$Res> {
  factory $PqzAnonOwedBy_AnyoneCopyWith(PqzAnonOwedBy_Anyone value, $Res Function(PqzAnonOwedBy_Anyone) _then) = _$PqzAnonOwedBy_AnyoneCopyWithImpl;
@useResult
$Res call({
 bool linked, String? feeRecipient
});




}
/// @nodoc
class _$PqzAnonOwedBy_AnyoneCopyWithImpl<$Res>
    implements $PqzAnonOwedBy_AnyoneCopyWith<$Res> {
  _$PqzAnonOwedBy_AnyoneCopyWithImpl(this._self, this._then);

  final PqzAnonOwedBy_Anyone _self;
  final $Res Function(PqzAnonOwedBy_Anyone) _then;

/// Create a copy of PqzAnonOwedBy
/// with the given fields replaced by the non-null parameter values.
@pragma('vm:prefer-inline') $Res call({Object? linked = null,Object? feeRecipient = freezed,}) {
  return _then(PqzAnonOwedBy_Anyone(
linked: null == linked ? _self.linked : linked // ignore: cast_nullable_to_non_nullable
as bool,feeRecipient: freezed == feeRecipient ? _self.feeRecipient : feeRecipient // ignore: cast_nullable_to_non_nullable
as String?,
  ));
}


}

/// @nodoc


class PqzAnonOwedBy_Own extends PqzAnonOwedBy {
  const PqzAnonOwedBy_Own({required this.account, required this.linked, this.feeRecipient}): super._();
  

 final  String account;
 final  bool linked;
 final  String? feeRecipient;

/// Create a copy of PqzAnonOwedBy
/// with the given fields replaced by the non-null parameter values.
@JsonKey(includeFromJson: false, includeToJson: false)
@pragma('vm:prefer-inline')
$PqzAnonOwedBy_OwnCopyWith<PqzAnonOwedBy_Own> get copyWith => _$PqzAnonOwedBy_OwnCopyWithImpl<PqzAnonOwedBy_Own>(this, _$identity);



@override
bool operator ==(Object other) {
    return identical(this, other) || (other.runtimeType == runtimeType&&other is PqzAnonOwedBy_Own&&(identical(other.account, account) || other.account == account)&&(identical(other.linked, linked) || other.linked == linked)&&(identical(other.feeRecipient, feeRecipient) || other.feeRecipient == feeRecipient));
}


@override
int get hashCode {
    return Object.hash(runtimeType,account,linked,feeRecipient);
}

@override
String toString() {
    return 'PqzAnonOwedBy.own(account: $account, linked: $linked, feeRecipient: $feeRecipient)';
}


}

/// @nodoc
abstract mixin class $PqzAnonOwedBy_OwnCopyWith<$Res> implements $PqzAnonOwedByCopyWith<$Res> {
  factory $PqzAnonOwedBy_OwnCopyWith(PqzAnonOwedBy_Own value, $Res Function(PqzAnonOwedBy_Own) _then) = _$PqzAnonOwedBy_OwnCopyWithImpl;
@useResult
$Res call({
 String account, bool linked, String? feeRecipient
});




}
/// @nodoc
class _$PqzAnonOwedBy_OwnCopyWithImpl<$Res>
    implements $PqzAnonOwedBy_OwnCopyWith<$Res> {
  _$PqzAnonOwedBy_OwnCopyWithImpl(this._self, this._then);

  final PqzAnonOwedBy_Own _self;
  final $Res Function(PqzAnonOwedBy_Own) _then;

/// Create a copy of PqzAnonOwedBy
/// with the given fields replaced by the non-null parameter values.
@pragma('vm:prefer-inline') $Res call({Object? account = null,Object? linked = null,Object? feeRecipient = freezed,}) {
  return _then(PqzAnonOwedBy_Own(
account: null == account ? _self.account : account // ignore: cast_nullable_to_non_nullable
as String,linked: null == linked ? _self.linked : linked // ignore: cast_nullable_to_non_nullable
as bool,feeRecipient: freezed == feeRecipient ? _self.feeRecipient : feeRecipient // ignore: cast_nullable_to_non_nullable
as String?,
  ));
}


}

/// @nodoc
mixin _$PqzAnonPayout {





@override
bool operator ==(Object other) {
    return identical(this, other) || (other.runtimeType == runtimeType&&other is PqzAnonPayout);
}


@override
int get hashCode => runtimeType.hashCode;

@override
String toString() {
    return 'PqzAnonPayout()';
}


}

/// @nodoc
class $PqzAnonPayoutCopyWith<$Res>  {
$PqzAnonPayoutCopyWith(PqzAnonPayout _, $Res Function(PqzAnonPayout) __);
}


/// Adds pattern-matching-related methods to [PqzAnonPayout].
extension PqzAnonPayoutPatterns on PqzAnonPayout {
/// A variant of `map` that fallback to returning `orElse`.
///
/// It is equivalent to doing:
/// ```dart
/// switch (sealedClass) {
///   case final Subclass value:
///     return ...;
///   case _:
///     return orElse();
/// }
/// ```

@optionalTypeArgs TResult maybeMap<TResult extends Object?>({TResult Function( PqzAnonPayout_Public value)?  public,TResult Function( PqzAnonPayout_Hidden value)?  hidden,required TResult orElse(),}){
final _that = this;
switch (_that) {
case PqzAnonPayout_Public() when public != null:
return public(_that);case PqzAnonPayout_Hidden() when hidden != null:
return hidden(_that);case _:
  return orElse();

}
}
/// A `switch`-like method, using callbacks.
///
/// Callbacks receives the raw object, upcasted.
/// It is equivalent to doing:
/// ```dart
/// switch (sealedClass) {
///   case final Subclass value:
///     return ...;
///   case final Subclass2 value:
///     return ...;
/// }
/// ```

@optionalTypeArgs TResult map<TResult extends Object?>({required TResult Function( PqzAnonPayout_Public value)  public,required TResult Function( PqzAnonPayout_Hidden value)  hidden,}){
final _that = this;
switch (_that) {
case PqzAnonPayout_Public():
return public(_that);case PqzAnonPayout_Hidden():
return hidden(_that);}
}
/// A variant of `map` that fallback to returning `null`.
///
/// It is equivalent to doing:
/// ```dart
/// switch (sealedClass) {
///   case final Subclass value:
///     return ...;
///   case _:
///     return null;
/// }
/// ```

@optionalTypeArgs TResult? mapOrNull<TResult extends Object?>({TResult? Function( PqzAnonPayout_Public value)?  public,TResult? Function( PqzAnonPayout_Hidden value)?  hidden,}){
final _that = this;
switch (_that) {
case PqzAnonPayout_Public() when public != null:
return public(_that);case PqzAnonPayout_Hidden() when hidden != null:
return hidden(_that);case _:
  return null;

}
}
/// A variant of `when` that fallback to an `orElse` callback.
///
/// It is equivalent to doing:
/// ```dart
/// switch (sealedClass) {
///   case Subclass(:final field):
///     return ...;
///   case _:
///     return orElse();
/// }
/// ```

@optionalTypeArgs TResult maybeWhen<TResult extends Object?>({TResult Function( String recipient)?  public,TResult Function( String request)?  hidden,required TResult orElse(),}) {final _that = this;
switch (_that) {
case PqzAnonPayout_Public() when public != null:
return public(_that.recipient);case PqzAnonPayout_Hidden() when hidden != null:
return hidden(_that.request);case _:
  return orElse();

}
}
/// A `switch`-like method, using callbacks.
///
/// As opposed to `map`, this offers destructuring.
/// It is equivalent to doing:
/// ```dart
/// switch (sealedClass) {
///   case Subclass(:final field):
///     return ...;
///   case Subclass2(:final field2):
///     return ...;
/// }
/// ```

@optionalTypeArgs TResult when<TResult extends Object?>({required TResult Function( String recipient)  public,required TResult Function( String request)  hidden,}) {final _that = this;
switch (_that) {
case PqzAnonPayout_Public():
return public(_that.recipient);case PqzAnonPayout_Hidden():
return hidden(_that.request);}
}
/// A variant of `when` that fallback to returning `null`
///
/// It is equivalent to doing:
/// ```dart
/// switch (sealedClass) {
///   case Subclass(:final field):
///     return ...;
///   case _:
///     return null;
/// }
/// ```

@optionalTypeArgs TResult? whenOrNull<TResult extends Object?>({TResult? Function( String recipient)?  public,TResult? Function( String request)?  hidden,}) {final _that = this;
switch (_that) {
case PqzAnonPayout_Public() when public != null:
return public(_that.recipient);case PqzAnonPayout_Hidden() when hidden != null:
return hidden(_that.request);case _:
  return null;

}
}

}

/// @nodoc


class PqzAnonPayout_Public extends PqzAnonPayout {
  const PqzAnonPayout_Public({required this.recipient}): super._();
  

 final  String recipient;

/// Create a copy of PqzAnonPayout
/// with the given fields replaced by the non-null parameter values.
@JsonKey(includeFromJson: false, includeToJson: false)
@pragma('vm:prefer-inline')
$PqzAnonPayout_PublicCopyWith<PqzAnonPayout_Public> get copyWith => _$PqzAnonPayout_PublicCopyWithImpl<PqzAnonPayout_Public>(this, _$identity);



@override
bool operator ==(Object other) {
    return identical(this, other) || (other.runtimeType == runtimeType&&other is PqzAnonPayout_Public&&(identical(other.recipient, recipient) || other.recipient == recipient));
}


@override
int get hashCode {
    return Object.hash(runtimeType,recipient);
}

@override
String toString() {
    return 'PqzAnonPayout.public(recipient: $recipient)';
}


}

/// @nodoc
abstract mixin class $PqzAnonPayout_PublicCopyWith<$Res> implements $PqzAnonPayoutCopyWith<$Res> {
  factory $PqzAnonPayout_PublicCopyWith(PqzAnonPayout_Public value, $Res Function(PqzAnonPayout_Public) _then) = _$PqzAnonPayout_PublicCopyWithImpl;
@useResult
$Res call({
 String recipient
});




}
/// @nodoc
class _$PqzAnonPayout_PublicCopyWithImpl<$Res>
    implements $PqzAnonPayout_PublicCopyWith<$Res> {
  _$PqzAnonPayout_PublicCopyWithImpl(this._self, this._then);

  final PqzAnonPayout_Public _self;
  final $Res Function(PqzAnonPayout_Public) _then;

/// Create a copy of PqzAnonPayout
/// with the given fields replaced by the non-null parameter values.
@pragma('vm:prefer-inline') $Res call({Object? recipient = null,}) {
  return _then(PqzAnonPayout_Public(
recipient: null == recipient ? _self.recipient : recipient // ignore: cast_nullable_to_non_nullable
as String,
  ));
}


}

/// @nodoc


class PqzAnonPayout_Hidden extends PqzAnonPayout {
  const PqzAnonPayout_Hidden({required this.request}): super._();
  

 final  String request;

/// Create a copy of PqzAnonPayout
/// with the given fields replaced by the non-null parameter values.
@JsonKey(includeFromJson: false, includeToJson: false)
@pragma('vm:prefer-inline')
$PqzAnonPayout_HiddenCopyWith<PqzAnonPayout_Hidden> get copyWith => _$PqzAnonPayout_HiddenCopyWithImpl<PqzAnonPayout_Hidden>(this, _$identity);



@override
bool operator ==(Object other) {
    return identical(this, other) || (other.runtimeType == runtimeType&&other is PqzAnonPayout_Hidden&&(identical(other.request, request) || other.request == request));
}


@override
int get hashCode {
    return Object.hash(runtimeType,request);
}

@override
String toString() {
    return 'PqzAnonPayout.hidden(request: $request)';
}


}

/// @nodoc
abstract mixin class $PqzAnonPayout_HiddenCopyWith<$Res> implements $PqzAnonPayoutCopyWith<$Res> {
  factory $PqzAnonPayout_HiddenCopyWith(PqzAnonPayout_Hidden value, $Res Function(PqzAnonPayout_Hidden) _then) = _$PqzAnonPayout_HiddenCopyWithImpl;
@useResult
$Res call({
 String request
});




}
/// @nodoc
class _$PqzAnonPayout_HiddenCopyWithImpl<$Res>
    implements $PqzAnonPayout_HiddenCopyWith<$Res> {
  _$PqzAnonPayout_HiddenCopyWithImpl(this._self, this._then);

  final PqzAnonPayout_Hidden _self;
  final $Res Function(PqzAnonPayout_Hidden) _then;

/// Create a copy of PqzAnonPayout
/// with the given fields replaced by the non-null parameter values.
@pragma('vm:prefer-inline') $Res call({Object? request = null,}) {
  return _then(PqzAnonPayout_Hidden(
request: null == request ? _self.request : request // ignore: cast_nullable_to_non_nullable
as String,
  ));
}


}

/// @nodoc
mixin _$PqzAnonStepTwo {





@override
bool operator ==(Object other) {
    return identical(this, other) || (other.runtimeType == runtimeType&&other is PqzAnonStepTwo);
}


@override
int get hashCode => runtimeType.hashCode;

@override
String toString() {
    return 'PqzAnonStepTwo()';
}


}

/// @nodoc
class $PqzAnonStepTwoCopyWith<$Res>  {
$PqzAnonStepTwoCopyWith(PqzAnonStepTwo _, $Res Function(PqzAnonStepTwo) __);
}


/// Adds pattern-matching-related methods to [PqzAnonStepTwo].
extension PqzAnonStepTwoPatterns on PqzAnonStepTwo {
/// A variant of `map` that fallback to returning `orElse`.
///
/// It is equivalent to doing:
/// ```dart
/// switch (sealedClass) {
///   case final Subclass value:
///     return ...;
///   case _:
///     return orElse();
/// }
/// ```

@optionalTypeArgs TResult maybeMap<TResult extends Object?>({TResult Function( PqzAnonStepTwo_Landed value)?  landed,TResult Function( PqzAnonStepTwo_Waits value)?  waits,TResult Function( PqzAnonStepTwo_Ready value)?  ready,required TResult orElse(),}){
final _that = this;
switch (_that) {
case PqzAnonStepTwo_Landed() when landed != null:
return landed(_that);case PqzAnonStepTwo_Waits() when waits != null:
return waits(_that);case PqzAnonStepTwo_Ready() when ready != null:
return ready(_that);case _:
  return orElse();

}
}
/// A `switch`-like method, using callbacks.
///
/// Callbacks receives the raw object, upcasted.
/// It is equivalent to doing:
/// ```dart
/// switch (sealedClass) {
///   case final Subclass value:
///     return ...;
///   case final Subclass2 value:
///     return ...;
/// }
/// ```

@optionalTypeArgs TResult map<TResult extends Object?>({required TResult Function( PqzAnonStepTwo_Landed value)  landed,required TResult Function( PqzAnonStepTwo_Waits value)  waits,required TResult Function( PqzAnonStepTwo_Ready value)  ready,}){
final _that = this;
switch (_that) {
case PqzAnonStepTwo_Landed():
return landed(_that);case PqzAnonStepTwo_Waits():
return waits(_that);case PqzAnonStepTwo_Ready():
return ready(_that);}
}
/// A variant of `map` that fallback to returning `null`.
///
/// It is equivalent to doing:
/// ```dart
/// switch (sealedClass) {
///   case final Subclass value:
///     return ...;
///   case _:
///     return null;
/// }
/// ```

@optionalTypeArgs TResult? mapOrNull<TResult extends Object?>({TResult? Function( PqzAnonStepTwo_Landed value)?  landed,TResult? Function( PqzAnonStepTwo_Waits value)?  waits,TResult? Function( PqzAnonStepTwo_Ready value)?  ready,}){
final _that = this;
switch (_that) {
case PqzAnonStepTwo_Landed() when landed != null:
return landed(_that);case PqzAnonStepTwo_Waits() when waits != null:
return waits(_that);case PqzAnonStepTwo_Ready() when ready != null:
return ready(_that);case _:
  return null;

}
}
/// A variant of `when` that fallback to an `orElse` callback.
///
/// It is equivalent to doing:
/// ```dart
/// switch (sealedClass) {
///   case Subclass(:final field):
///     return ...;
///   case _:
///     return orElse();
/// }
/// ```

@optionalTypeArgs TResult maybeWhen<TResult extends Object?>({TResult Function()?  landed,TResult Function( String? op)?  waits,TResult Function( ArcPrepared prepared)?  ready,required TResult orElse(),}) {final _that = this;
switch (_that) {
case PqzAnonStepTwo_Landed() when landed != null:
return landed();case PqzAnonStepTwo_Waits() when waits != null:
return waits(_that.op);case PqzAnonStepTwo_Ready() when ready != null:
return ready(_that.prepared);case _:
  return orElse();

}
}
/// A `switch`-like method, using callbacks.
///
/// As opposed to `map`, this offers destructuring.
/// It is equivalent to doing:
/// ```dart
/// switch (sealedClass) {
///   case Subclass(:final field):
///     return ...;
///   case Subclass2(:final field2):
///     return ...;
/// }
/// ```

@optionalTypeArgs TResult when<TResult extends Object?>({required TResult Function()  landed,required TResult Function( String? op)  waits,required TResult Function( ArcPrepared prepared)  ready,}) {final _that = this;
switch (_that) {
case PqzAnonStepTwo_Landed():
return landed();case PqzAnonStepTwo_Waits():
return waits(_that.op);case PqzAnonStepTwo_Ready():
return ready(_that.prepared);}
}
/// A variant of `when` that fallback to returning `null`
///
/// It is equivalent to doing:
/// ```dart
/// switch (sealedClass) {
///   case Subclass(:final field):
///     return ...;
///   case _:
///     return null;
/// }
/// ```

@optionalTypeArgs TResult? whenOrNull<TResult extends Object?>({TResult? Function()?  landed,TResult? Function( String? op)?  waits,TResult? Function( ArcPrepared prepared)?  ready,}) {final _that = this;
switch (_that) {
case PqzAnonStepTwo_Landed() when landed != null:
return landed();case PqzAnonStepTwo_Waits() when waits != null:
return waits(_that.op);case PqzAnonStepTwo_Ready() when ready != null:
return ready(_that.prepared);case _:
  return null;

}
}

}

/// @nodoc


class PqzAnonStepTwo_Landed extends PqzAnonStepTwo {
  const PqzAnonStepTwo_Landed(): super._();
  






@override
bool operator ==(Object other) {
    return identical(this, other) || (other.runtimeType == runtimeType&&other is PqzAnonStepTwo_Landed);
}


@override
int get hashCode => runtimeType.hashCode;

@override
String toString() {
    return 'PqzAnonStepTwo.landed()';
}


}




/// @nodoc


class PqzAnonStepTwo_Waits extends PqzAnonStepTwo {
  const PqzAnonStepTwo_Waits({this.op}): super._();
  

 final  String? op;

/// Create a copy of PqzAnonStepTwo
/// with the given fields replaced by the non-null parameter values.
@JsonKey(includeFromJson: false, includeToJson: false)
@pragma('vm:prefer-inline')
$PqzAnonStepTwo_WaitsCopyWith<PqzAnonStepTwo_Waits> get copyWith => _$PqzAnonStepTwo_WaitsCopyWithImpl<PqzAnonStepTwo_Waits>(this, _$identity);



@override
bool operator ==(Object other) {
    return identical(this, other) || (other.runtimeType == runtimeType&&other is PqzAnonStepTwo_Waits&&(identical(other.op, op) || other.op == op));
}


@override
int get hashCode {
    return Object.hash(runtimeType,op);
}

@override
String toString() {
    return 'PqzAnonStepTwo.waits(op: $op)';
}


}

/// @nodoc
abstract mixin class $PqzAnonStepTwo_WaitsCopyWith<$Res> implements $PqzAnonStepTwoCopyWith<$Res> {
  factory $PqzAnonStepTwo_WaitsCopyWith(PqzAnonStepTwo_Waits value, $Res Function(PqzAnonStepTwo_Waits) _then) = _$PqzAnonStepTwo_WaitsCopyWithImpl;
@useResult
$Res call({
 String? op
});




}
/// @nodoc
class _$PqzAnonStepTwo_WaitsCopyWithImpl<$Res>
    implements $PqzAnonStepTwo_WaitsCopyWith<$Res> {
  _$PqzAnonStepTwo_WaitsCopyWithImpl(this._self, this._then);

  final PqzAnonStepTwo_Waits _self;
  final $Res Function(PqzAnonStepTwo_Waits) _then;

/// Create a copy of PqzAnonStepTwo
/// with the given fields replaced by the non-null parameter values.
@pragma('vm:prefer-inline') $Res call({Object? op = freezed,}) {
  return _then(PqzAnonStepTwo_Waits(
op: freezed == op ? _self.op : op // ignore: cast_nullable_to_non_nullable
as String?,
  ));
}


}

/// @nodoc


class PqzAnonStepTwo_Ready extends PqzAnonStepTwo {
  const PqzAnonStepTwo_Ready({required this.prepared}): super._();
  

 final  ArcPrepared prepared;

/// Create a copy of PqzAnonStepTwo
/// with the given fields replaced by the non-null parameter values.
@JsonKey(includeFromJson: false, includeToJson: false)
@pragma('vm:prefer-inline')
$PqzAnonStepTwo_ReadyCopyWith<PqzAnonStepTwo_Ready> get copyWith => _$PqzAnonStepTwo_ReadyCopyWithImpl<PqzAnonStepTwo_Ready>(this, _$identity);



@override
bool operator ==(Object other) {
    return identical(this, other) || (other.runtimeType == runtimeType&&other is PqzAnonStepTwo_Ready&&(identical(other.prepared, prepared) || other.prepared == prepared));
}


@override
int get hashCode {
    return Object.hash(runtimeType,prepared);
}

@override
String toString() {
    return 'PqzAnonStepTwo.ready(prepared: $prepared)';
}


}

/// @nodoc
abstract mixin class $PqzAnonStepTwo_ReadyCopyWith<$Res> implements $PqzAnonStepTwoCopyWith<$Res> {
  factory $PqzAnonStepTwo_ReadyCopyWith(PqzAnonStepTwo_Ready value, $Res Function(PqzAnonStepTwo_Ready) _then) = _$PqzAnonStepTwo_ReadyCopyWithImpl;
@useResult
$Res call({
 ArcPrepared prepared
});




}
/// @nodoc
class _$PqzAnonStepTwo_ReadyCopyWithImpl<$Res>
    implements $PqzAnonStepTwo_ReadyCopyWith<$Res> {
  _$PqzAnonStepTwo_ReadyCopyWithImpl(this._self, this._then);

  final PqzAnonStepTwo_Ready _self;
  final $Res Function(PqzAnonStepTwo_Ready) _then;

/// Create a copy of PqzAnonStepTwo
/// with the given fields replaced by the non-null parameter values.
@pragma('vm:prefer-inline') $Res call({Object? prepared = null,}) {
  return _then(PqzAnonStepTwo_Ready(
prepared: null == prepared ? _self.prepared : prepared // ignore: cast_nullable_to_non_nullable
as ArcPrepared,
  ));
}


}

/// @nodoc
mixin _$PqzAnonTaxNext {

 Object get field0;



@override
bool operator ==(Object other) {
  final _this = this as PqzAnonTaxNext;
  return identical(this, other) || (other.runtimeType == runtimeType&&other is PqzAnonTaxNext&&const DeepCollectionEquality().equals(other.field0, _this.field0));
}


@override
int get hashCode {
  final _this = this as PqzAnonTaxNext;
  return Object.hash(runtimeType,const DeepCollectionEquality().hash(_this.field0));
}

@override
String toString() {
  final _this = this as PqzAnonTaxNext;
  return 'PqzAnonTaxNext(field0: ${_this.field0})';
}


}

/// @nodoc
class $PqzAnonTaxNextCopyWith<$Res>  {
$PqzAnonTaxNextCopyWith(PqzAnonTaxNext _, $Res Function(PqzAnonTaxNext) __);
}


/// Adds pattern-matching-related methods to [PqzAnonTaxNext].
extension PqzAnonTaxNextPatterns on PqzAnonTaxNext {
/// A variant of `map` that fallback to returning `orElse`.
///
/// It is equivalent to doing:
/// ```dart
/// switch (sealedClass) {
///   case final Subclass value:
///     return ...;
///   case _:
///     return orElse();
/// }
/// ```

@optionalTypeArgs TResult maybeMap<TResult extends Object?>({TResult Function( PqzAnonTaxNext_Owed value)?  owed,TResult Function( PqzAnonTaxNext_Confirm value)?  confirm,required TResult orElse(),}){
final _that = this;
switch (_that) {
case PqzAnonTaxNext_Owed() when owed != null:
return owed(_that);case PqzAnonTaxNext_Confirm() when confirm != null:
return confirm(_that);case _:
  return orElse();

}
}
/// A `switch`-like method, using callbacks.
///
/// Callbacks receives the raw object, upcasted.
/// It is equivalent to doing:
/// ```dart
/// switch (sealedClass) {
///   case final Subclass value:
///     return ...;
///   case final Subclass2 value:
///     return ...;
/// }
/// ```

@optionalTypeArgs TResult map<TResult extends Object?>({required TResult Function( PqzAnonTaxNext_Owed value)  owed,required TResult Function( PqzAnonTaxNext_Confirm value)  confirm,}){
final _that = this;
switch (_that) {
case PqzAnonTaxNext_Owed():
return owed(_that);case PqzAnonTaxNext_Confirm():
return confirm(_that);}
}
/// A variant of `map` that fallback to returning `null`.
///
/// It is equivalent to doing:
/// ```dart
/// switch (sealedClass) {
///   case final Subclass value:
///     return ...;
///   case _:
///     return null;
/// }
/// ```

@optionalTypeArgs TResult? mapOrNull<TResult extends Object?>({TResult? Function( PqzAnonTaxNext_Owed value)?  owed,TResult? Function( PqzAnonTaxNext_Confirm value)?  confirm,}){
final _that = this;
switch (_that) {
case PqzAnonTaxNext_Owed() when owed != null:
return owed(_that);case PqzAnonTaxNext_Confirm() when confirm != null:
return confirm(_that);case _:
  return null;

}
}
/// A variant of `when` that fallback to an `orElse` callback.
///
/// It is equivalent to doing:
/// ```dart
/// switch (sealedClass) {
///   case Subclass(:final field):
///     return ...;
///   case _:
///     return orElse();
/// }
/// ```

@optionalTypeArgs TResult maybeWhen<TResult extends Object?>({TResult Function( PqzAnonOwed field0)?  owed,TResult Function( ArcPqzAnonTaxReview field0)?  confirm,required TResult orElse(),}) {final _that = this;
switch (_that) {
case PqzAnonTaxNext_Owed() when owed != null:
return owed(_that.field0);case PqzAnonTaxNext_Confirm() when confirm != null:
return confirm(_that.field0);case _:
  return orElse();

}
}
/// A `switch`-like method, using callbacks.
///
/// As opposed to `map`, this offers destructuring.
/// It is equivalent to doing:
/// ```dart
/// switch (sealedClass) {
///   case Subclass(:final field):
///     return ...;
///   case Subclass2(:final field2):
///     return ...;
/// }
/// ```

@optionalTypeArgs TResult when<TResult extends Object?>({required TResult Function( PqzAnonOwed field0)  owed,required TResult Function( ArcPqzAnonTaxReview field0)  confirm,}) {final _that = this;
switch (_that) {
case PqzAnonTaxNext_Owed():
return owed(_that.field0);case PqzAnonTaxNext_Confirm():
return confirm(_that.field0);}
}
/// A variant of `when` that fallback to returning `null`
///
/// It is equivalent to doing:
/// ```dart
/// switch (sealedClass) {
///   case Subclass(:final field):
///     return ...;
///   case _:
///     return null;
/// }
/// ```

@optionalTypeArgs TResult? whenOrNull<TResult extends Object?>({TResult? Function( PqzAnonOwed field0)?  owed,TResult? Function( ArcPqzAnonTaxReview field0)?  confirm,}) {final _that = this;
switch (_that) {
case PqzAnonTaxNext_Owed() when owed != null:
return owed(_that.field0);case PqzAnonTaxNext_Confirm() when confirm != null:
return confirm(_that.field0);case _:
  return null;

}
}

}

/// @nodoc


class PqzAnonTaxNext_Owed extends PqzAnonTaxNext {
  const PqzAnonTaxNext_Owed(this.field0): super._();
  

@override final  PqzAnonOwed field0;

/// Create a copy of PqzAnonTaxNext
/// with the given fields replaced by the non-null parameter values.
@JsonKey(includeFromJson: false, includeToJson: false)
@pragma('vm:prefer-inline')
$PqzAnonTaxNext_OwedCopyWith<PqzAnonTaxNext_Owed> get copyWith => _$PqzAnonTaxNext_OwedCopyWithImpl<PqzAnonTaxNext_Owed>(this, _$identity);



@override
bool operator ==(Object other) {
    return identical(this, other) || (other.runtimeType == runtimeType&&other is PqzAnonTaxNext_Owed&&(identical(other.field0, field0) || other.field0 == field0));
}


@override
int get hashCode {
    return Object.hash(runtimeType,field0);
}

@override
String toString() {
    return 'PqzAnonTaxNext.owed(field0: $field0)';
}


}

/// @nodoc
abstract mixin class $PqzAnonTaxNext_OwedCopyWith<$Res> implements $PqzAnonTaxNextCopyWith<$Res> {
  factory $PqzAnonTaxNext_OwedCopyWith(PqzAnonTaxNext_Owed value, $Res Function(PqzAnonTaxNext_Owed) _then) = _$PqzAnonTaxNext_OwedCopyWithImpl;
@useResult
$Res call({
 PqzAnonOwed field0
});


$PqzAnonOwedCopyWith<$Res> get field0;

}
/// @nodoc
class _$PqzAnonTaxNext_OwedCopyWithImpl<$Res>
    implements $PqzAnonTaxNext_OwedCopyWith<$Res> {
  _$PqzAnonTaxNext_OwedCopyWithImpl(this._self, this._then);

  final PqzAnonTaxNext_Owed _self;
  final $Res Function(PqzAnonTaxNext_Owed) _then;

/// Create a copy of PqzAnonTaxNext
/// with the given fields replaced by the non-null parameter values.
@pragma('vm:prefer-inline') $Res call({Object? field0 = null,}) {
  return _then(PqzAnonTaxNext_Owed(
null == field0 ? _self.field0 : field0 // ignore: cast_nullable_to_non_nullable
as PqzAnonOwed,
  ));
}

/// Create a copy of PqzAnonTaxNext
/// with the given fields replaced by the non-null parameter values.
@override
@pragma('vm:prefer-inline')
$PqzAnonOwedCopyWith<$Res> get field0 {
  
  return $PqzAnonOwedCopyWith<$Res>(_self.field0, (value) {
    return _then(_self.copyWith(field0: value));
  });
}
}

/// @nodoc


class PqzAnonTaxNext_Confirm extends PqzAnonTaxNext {
  const PqzAnonTaxNext_Confirm(this.field0): super._();
  

@override final  ArcPqzAnonTaxReview field0;

/// Create a copy of PqzAnonTaxNext
/// with the given fields replaced by the non-null parameter values.
@JsonKey(includeFromJson: false, includeToJson: false)
@pragma('vm:prefer-inline')
$PqzAnonTaxNext_ConfirmCopyWith<PqzAnonTaxNext_Confirm> get copyWith => _$PqzAnonTaxNext_ConfirmCopyWithImpl<PqzAnonTaxNext_Confirm>(this, _$identity);



@override
bool operator ==(Object other) {
    return identical(this, other) || (other.runtimeType == runtimeType&&other is PqzAnonTaxNext_Confirm&&(identical(other.field0, field0) || other.field0 == field0));
}


@override
int get hashCode {
    return Object.hash(runtimeType,field0);
}

@override
String toString() {
    return 'PqzAnonTaxNext.confirm(field0: $field0)';
}


}

/// @nodoc
abstract mixin class $PqzAnonTaxNext_ConfirmCopyWith<$Res> implements $PqzAnonTaxNextCopyWith<$Res> {
  factory $PqzAnonTaxNext_ConfirmCopyWith(PqzAnonTaxNext_Confirm value, $Res Function(PqzAnonTaxNext_Confirm) _then) = _$PqzAnonTaxNext_ConfirmCopyWithImpl;
@useResult
$Res call({
 ArcPqzAnonTaxReview field0
});




}
/// @nodoc
class _$PqzAnonTaxNext_ConfirmCopyWithImpl<$Res>
    implements $PqzAnonTaxNext_ConfirmCopyWith<$Res> {
  _$PqzAnonTaxNext_ConfirmCopyWithImpl(this._self, this._then);

  final PqzAnonTaxNext_Confirm _self;
  final $Res Function(PqzAnonTaxNext_Confirm) _then;

/// Create a copy of PqzAnonTaxNext
/// with the given fields replaced by the non-null parameter values.
@pragma('vm:prefer-inline') $Res call({Object? field0 = null,}) {
  return _then(PqzAnonTaxNext_Confirm(
null == field0 ? _self.field0 : field0 // ignore: cast_nullable_to_non_nullable
as ArcPqzAnonTaxReview,
  ));
}


}

/// @nodoc
mixin _$PqzAnonVersionUse {





@override
bool operator ==(Object other) {
    return identical(this, other) || (other.runtimeType == runtimeType&&other is PqzAnonVersionUse);
}


@override
int get hashCode => runtimeType.hashCode;

@override
String toString() {
    return 'PqzAnonVersionUse()';
}


}

/// @nodoc
class $PqzAnonVersionUseCopyWith<$Res>  {
$PqzAnonVersionUseCopyWith(PqzAnonVersionUse _, $Res Function(PqzAnonVersionUse) __);
}


/// Adds pattern-matching-related methods to [PqzAnonVersionUse].
extension PqzAnonVersionUsePatterns on PqzAnonVersionUse {
/// A variant of `map` that fallback to returning `orElse`.
///
/// It is equivalent to doing:
/// ```dart
/// switch (sealedClass) {
///   case final Subclass value:
///     return ...;
///   case _:
///     return orElse();
/// }
/// ```

@optionalTypeArgs TResult maybeMap<TResult extends Object?>({TResult Function( PqzAnonVersionUse_Dedicated value)?  dedicated,TResult Function( PqzAnonVersionUse_Shared value)?  shared,TResult Function( PqzAnonVersionUse_Unconfirmed value)?  unconfirmed,required TResult orElse(),}){
final _that = this;
switch (_that) {
case PqzAnonVersionUse_Dedicated() when dedicated != null:
return dedicated(_that);case PqzAnonVersionUse_Shared() when shared != null:
return shared(_that);case PqzAnonVersionUse_Unconfirmed() when unconfirmed != null:
return unconfirmed(_that);case _:
  return orElse();

}
}
/// A `switch`-like method, using callbacks.
///
/// Callbacks receives the raw object, upcasted.
/// It is equivalent to doing:
/// ```dart
/// switch (sealedClass) {
///   case final Subclass value:
///     return ...;
///   case final Subclass2 value:
///     return ...;
/// }
/// ```

@optionalTypeArgs TResult map<TResult extends Object?>({required TResult Function( PqzAnonVersionUse_Dedicated value)  dedicated,required TResult Function( PqzAnonVersionUse_Shared value)  shared,required TResult Function( PqzAnonVersionUse_Unconfirmed value)  unconfirmed,}){
final _that = this;
switch (_that) {
case PqzAnonVersionUse_Dedicated():
return dedicated(_that);case PqzAnonVersionUse_Shared():
return shared(_that);case PqzAnonVersionUse_Unconfirmed():
return unconfirmed(_that);}
}
/// A variant of `map` that fallback to returning `null`.
///
/// It is equivalent to doing:
/// ```dart
/// switch (sealedClass) {
///   case final Subclass value:
///     return ...;
///   case _:
///     return null;
/// }
/// ```

@optionalTypeArgs TResult? mapOrNull<TResult extends Object?>({TResult? Function( PqzAnonVersionUse_Dedicated value)?  dedicated,TResult? Function( PqzAnonVersionUse_Shared value)?  shared,TResult? Function( PqzAnonVersionUse_Unconfirmed value)?  unconfirmed,}){
final _that = this;
switch (_that) {
case PqzAnonVersionUse_Dedicated() when dedicated != null:
return dedicated(_that);case PqzAnonVersionUse_Shared() when shared != null:
return shared(_that);case PqzAnonVersionUse_Unconfirmed() when unconfirmed != null:
return unconfirmed(_that);case _:
  return null;

}
}
/// A variant of `when` that fallback to an `orElse` callback.
///
/// It is equivalent to doing:
/// ```dart
/// switch (sealedClass) {
///   case Subclass(:final field):
///     return ...;
///   case _:
///     return orElse();
/// }
/// ```

@optionalTypeArgs TResult maybeWhen<TResult extends Object?>({TResult Function( String chainUid,  String token,  BigInt? point,  Uint64List earlier)?  dedicated,TResult Function()?  shared,TResult Function()?  unconfirmed,required TResult orElse(),}) {final _that = this;
switch (_that) {
case PqzAnonVersionUse_Dedicated() when dedicated != null:
return dedicated(_that.chainUid,_that.token,_that.point,_that.earlier);case PqzAnonVersionUse_Shared() when shared != null:
return shared();case PqzAnonVersionUse_Unconfirmed() when unconfirmed != null:
return unconfirmed();case _:
  return orElse();

}
}
/// A `switch`-like method, using callbacks.
///
/// As opposed to `map`, this offers destructuring.
/// It is equivalent to doing:
/// ```dart
/// switch (sealedClass) {
///   case Subclass(:final field):
///     return ...;
///   case Subclass2(:final field2):
///     return ...;
/// }
/// ```

@optionalTypeArgs TResult when<TResult extends Object?>({required TResult Function( String chainUid,  String token,  BigInt? point,  Uint64List earlier)  dedicated,required TResult Function()  shared,required TResult Function()  unconfirmed,}) {final _that = this;
switch (_that) {
case PqzAnonVersionUse_Dedicated():
return dedicated(_that.chainUid,_that.token,_that.point,_that.earlier);case PqzAnonVersionUse_Shared():
return shared();case PqzAnonVersionUse_Unconfirmed():
return unconfirmed();}
}
/// A variant of `when` that fallback to returning `null`
///
/// It is equivalent to doing:
/// ```dart
/// switch (sealedClass) {
///   case Subclass(:final field):
///     return ...;
///   case _:
///     return null;
/// }
/// ```

@optionalTypeArgs TResult? whenOrNull<TResult extends Object?>({TResult? Function( String chainUid,  String token,  BigInt? point,  Uint64List earlier)?  dedicated,TResult? Function()?  shared,TResult? Function()?  unconfirmed,}) {final _that = this;
switch (_that) {
case PqzAnonVersionUse_Dedicated() when dedicated != null:
return dedicated(_that.chainUid,_that.token,_that.point,_that.earlier);case PqzAnonVersionUse_Shared() when shared != null:
return shared();case PqzAnonVersionUse_Unconfirmed() when unconfirmed != null:
return unconfirmed();case _:
  return null;

}
}

}

/// @nodoc


class PqzAnonVersionUse_Dedicated extends PqzAnonVersionUse {
  const PqzAnonVersionUse_Dedicated({required this.chainUid, required this.token, this.point, required this.earlier}): super._();
  

 final  String chainUid;
 final  String token;
 final  BigInt? point;
 final  Uint64List earlier;

/// Create a copy of PqzAnonVersionUse
/// with the given fields replaced by the non-null parameter values.
@JsonKey(includeFromJson: false, includeToJson: false)
@pragma('vm:prefer-inline')
$PqzAnonVersionUse_DedicatedCopyWith<PqzAnonVersionUse_Dedicated> get copyWith => _$PqzAnonVersionUse_DedicatedCopyWithImpl<PqzAnonVersionUse_Dedicated>(this, _$identity);



@override
bool operator ==(Object other) {
    return identical(this, other) || (other.runtimeType == runtimeType&&other is PqzAnonVersionUse_Dedicated&&(identical(other.chainUid, chainUid) || other.chainUid == chainUid)&&(identical(other.token, token) || other.token == token)&&(identical(other.point, point) || other.point == point)&&const DeepCollectionEquality().equals(other.earlier, earlier));
}


@override
int get hashCode {
    return Object.hash(runtimeType,chainUid,token,point,const DeepCollectionEquality().hash(earlier));
}

@override
String toString() {
    return 'PqzAnonVersionUse.dedicated(chainUid: $chainUid, token: $token, point: $point, earlier: $earlier)';
}


}

/// @nodoc
abstract mixin class $PqzAnonVersionUse_DedicatedCopyWith<$Res> implements $PqzAnonVersionUseCopyWith<$Res> {
  factory $PqzAnonVersionUse_DedicatedCopyWith(PqzAnonVersionUse_Dedicated value, $Res Function(PqzAnonVersionUse_Dedicated) _then) = _$PqzAnonVersionUse_DedicatedCopyWithImpl;
@useResult
$Res call({
 String chainUid, String token, BigInt? point, Uint64List earlier
});




}
/// @nodoc
class _$PqzAnonVersionUse_DedicatedCopyWithImpl<$Res>
    implements $PqzAnonVersionUse_DedicatedCopyWith<$Res> {
  _$PqzAnonVersionUse_DedicatedCopyWithImpl(this._self, this._then);

  final PqzAnonVersionUse_Dedicated _self;
  final $Res Function(PqzAnonVersionUse_Dedicated) _then;

/// Create a copy of PqzAnonVersionUse
/// with the given fields replaced by the non-null parameter values.
@pragma('vm:prefer-inline') $Res call({Object? chainUid = null,Object? token = null,Object? point = freezed,Object? earlier = null,}) {
  return _then(PqzAnonVersionUse_Dedicated(
chainUid: null == chainUid ? _self.chainUid : chainUid // ignore: cast_nullable_to_non_nullable
as String,token: null == token ? _self.token : token // ignore: cast_nullable_to_non_nullable
as String,point: freezed == point ? _self.point : point // ignore: cast_nullable_to_non_nullable
as BigInt?,earlier: null == earlier ? _self.earlier : earlier // ignore: cast_nullable_to_non_nullable
as Uint64List,
  ));
}


}

/// @nodoc


class PqzAnonVersionUse_Shared extends PqzAnonVersionUse {
  const PqzAnonVersionUse_Shared(): super._();
  






@override
bool operator ==(Object other) {
    return identical(this, other) || (other.runtimeType == runtimeType&&other is PqzAnonVersionUse_Shared);
}


@override
int get hashCode => runtimeType.hashCode;

@override
String toString() {
    return 'PqzAnonVersionUse.shared()';
}


}




/// @nodoc


class PqzAnonVersionUse_Unconfirmed extends PqzAnonVersionUse {
  const PqzAnonVersionUse_Unconfirmed(): super._();
  






@override
bool operator ==(Object other) {
    return identical(this, other) || (other.runtimeType == runtimeType&&other is PqzAnonVersionUse_Unconfirmed);
}


@override
int get hashCode => runtimeType.hashCode;

@override
String toString() {
    return 'PqzAnonVersionUse.unconfirmed()';
}


}




/// @nodoc
mixin _$PqzAuditPaid {





@override
bool operator ==(Object other) {
    return identical(this, other) || (other.runtimeType == runtimeType&&other is PqzAuditPaid);
}


@override
int get hashCode => runtimeType.hashCode;

@override
String toString() {
    return 'PqzAuditPaid()';
}


}

/// @nodoc
class $PqzAuditPaidCopyWith<$Res>  {
$PqzAuditPaidCopyWith(PqzAuditPaid _, $Res Function(PqzAuditPaid) __);
}


/// Adds pattern-matching-related methods to [PqzAuditPaid].
extension PqzAuditPaidPatterns on PqzAuditPaid {
/// A variant of `map` that fallback to returning `orElse`.
///
/// It is equivalent to doing:
/// ```dart
/// switch (sealedClass) {
///   case final Subclass value:
///     return ...;
///   case _:
///     return orElse();
/// }
/// ```

@optionalTypeArgs TResult maybeMap<TResult extends Object?>({TResult Function( PqzAuditPaid_Account value)?  account,TResult Function( PqzAuditPaid_Pool value)?  pool,required TResult orElse(),}){
final _that = this;
switch (_that) {
case PqzAuditPaid_Account() when account != null:
return account(_that);case PqzAuditPaid_Pool() when pool != null:
return pool(_that);case _:
  return orElse();

}
}
/// A `switch`-like method, using callbacks.
///
/// Callbacks receives the raw object, upcasted.
/// It is equivalent to doing:
/// ```dart
/// switch (sealedClass) {
///   case final Subclass value:
///     return ...;
///   case final Subclass2 value:
///     return ...;
/// }
/// ```

@optionalTypeArgs TResult map<TResult extends Object?>({required TResult Function( PqzAuditPaid_Account value)  account,required TResult Function( PqzAuditPaid_Pool value)  pool,}){
final _that = this;
switch (_that) {
case PqzAuditPaid_Account():
return account(_that);case PqzAuditPaid_Pool():
return pool(_that);}
}
/// A variant of `map` that fallback to returning `null`.
///
/// It is equivalent to doing:
/// ```dart
/// switch (sealedClass) {
///   case final Subclass value:
///     return ...;
///   case _:
///     return null;
/// }
/// ```

@optionalTypeArgs TResult? mapOrNull<TResult extends Object?>({TResult? Function( PqzAuditPaid_Account value)?  account,TResult? Function( PqzAuditPaid_Pool value)?  pool,}){
final _that = this;
switch (_that) {
case PqzAuditPaid_Account() when account != null:
return account(_that);case PqzAuditPaid_Pool() when pool != null:
return pool(_that);case _:
  return null;

}
}
/// A variant of `when` that fallback to an `orElse` callback.
///
/// It is equivalent to doing:
/// ```dart
/// switch (sealedClass) {
///   case Subclass(:final field):
///     return ...;
///   case _:
///     return orElse();
/// }
/// ```

@optionalTypeArgs TResult maybeWhen<TResult extends Object?>({TResult Function( String ua)?  account,TResult Function()?  pool,required TResult orElse(),}) {final _that = this;
switch (_that) {
case PqzAuditPaid_Account() when account != null:
return account(_that.ua);case PqzAuditPaid_Pool() when pool != null:
return pool();case _:
  return orElse();

}
}
/// A `switch`-like method, using callbacks.
///
/// As opposed to `map`, this offers destructuring.
/// It is equivalent to doing:
/// ```dart
/// switch (sealedClass) {
///   case Subclass(:final field):
///     return ...;
///   case Subclass2(:final field2):
///     return ...;
/// }
/// ```

@optionalTypeArgs TResult when<TResult extends Object?>({required TResult Function( String ua)  account,required TResult Function()  pool,}) {final _that = this;
switch (_that) {
case PqzAuditPaid_Account():
return account(_that.ua);case PqzAuditPaid_Pool():
return pool();}
}
/// A variant of `when` that fallback to returning `null`
///
/// It is equivalent to doing:
/// ```dart
/// switch (sealedClass) {
///   case Subclass(:final field):
///     return ...;
///   case _:
///     return null;
/// }
/// ```

@optionalTypeArgs TResult? whenOrNull<TResult extends Object?>({TResult? Function( String ua)?  account,TResult? Function()?  pool,}) {final _that = this;
switch (_that) {
case PqzAuditPaid_Account() when account != null:
return account(_that.ua);case PqzAuditPaid_Pool() when pool != null:
return pool();case _:
  return null;

}
}

}

/// @nodoc


class PqzAuditPaid_Account extends PqzAuditPaid {
  const PqzAuditPaid_Account({required this.ua}): super._();
  

 final  String ua;

/// Create a copy of PqzAuditPaid
/// with the given fields replaced by the non-null parameter values.
@JsonKey(includeFromJson: false, includeToJson: false)
@pragma('vm:prefer-inline')
$PqzAuditPaid_AccountCopyWith<PqzAuditPaid_Account> get copyWith => _$PqzAuditPaid_AccountCopyWithImpl<PqzAuditPaid_Account>(this, _$identity);



@override
bool operator ==(Object other) {
    return identical(this, other) || (other.runtimeType == runtimeType&&other is PqzAuditPaid_Account&&(identical(other.ua, ua) || other.ua == ua));
}


@override
int get hashCode {
    return Object.hash(runtimeType,ua);
}

@override
String toString() {
    return 'PqzAuditPaid.account(ua: $ua)';
}


}

/// @nodoc
abstract mixin class $PqzAuditPaid_AccountCopyWith<$Res> implements $PqzAuditPaidCopyWith<$Res> {
  factory $PqzAuditPaid_AccountCopyWith(PqzAuditPaid_Account value, $Res Function(PqzAuditPaid_Account) _then) = _$PqzAuditPaid_AccountCopyWithImpl;
@useResult
$Res call({
 String ua
});




}
/// @nodoc
class _$PqzAuditPaid_AccountCopyWithImpl<$Res>
    implements $PqzAuditPaid_AccountCopyWith<$Res> {
  _$PqzAuditPaid_AccountCopyWithImpl(this._self, this._then);

  final PqzAuditPaid_Account _self;
  final $Res Function(PqzAuditPaid_Account) _then;

/// Create a copy of PqzAuditPaid
/// with the given fields replaced by the non-null parameter values.
@pragma('vm:prefer-inline') $Res call({Object? ua = null,}) {
  return _then(PqzAuditPaid_Account(
ua: null == ua ? _self.ua : ua // ignore: cast_nullable_to_non_nullable
as String,
  ));
}


}

/// @nodoc


class PqzAuditPaid_Pool extends PqzAuditPaid {
  const PqzAuditPaid_Pool(): super._();
  






@override
bool operator ==(Object other) {
    return identical(this, other) || (other.runtimeType == runtimeType&&other is PqzAuditPaid_Pool);
}


@override
int get hashCode => runtimeType.hashCode;

@override
String toString() {
    return 'PqzAuditPaid.pool()';
}


}




/// @nodoc
mixin _$PqzReceivedFrom {





@override
bool operator ==(Object other) {
    return identical(this, other) || (other.runtimeType == runtimeType&&other is PqzReceivedFrom);
}


@override
int get hashCode => runtimeType.hashCode;

@override
String toString() {
    return 'PqzReceivedFrom()';
}


}

/// @nodoc
class $PqzReceivedFromCopyWith<$Res>  {
$PqzReceivedFromCopyWith(PqzReceivedFrom _, $Res Function(PqzReceivedFrom) __);
}


/// Adds pattern-matching-related methods to [PqzReceivedFrom].
extension PqzReceivedFromPatterns on PqzReceivedFrom {
/// A variant of `map` that fallback to returning `orElse`.
///
/// It is equivalent to doing:
/// ```dart
/// switch (sealedClass) {
///   case final Subclass value:
///     return ...;
///   case _:
///     return orElse();
/// }
/// ```

@optionalTypeArgs TResult maybeMap<TResult extends Object?>({TResult Function( PqzReceivedFrom_Shield value)?  shield,TResult Function( PqzReceivedFrom_Transfer value)?  transfer,TResult Function( PqzReceivedFrom_Pool value)?  pool,TResult Function( PqzReceivedFrom_Unresolved value)?  unresolved,required TResult orElse(),}){
final _that = this;
switch (_that) {
case PqzReceivedFrom_Shield() when shield != null:
return shield(_that);case PqzReceivedFrom_Transfer() when transfer != null:
return transfer(_that);case PqzReceivedFrom_Pool() when pool != null:
return pool(_that);case PqzReceivedFrom_Unresolved() when unresolved != null:
return unresolved(_that);case _:
  return orElse();

}
}
/// A `switch`-like method, using callbacks.
///
/// Callbacks receives the raw object, upcasted.
/// It is equivalent to doing:
/// ```dart
/// switch (sealedClass) {
///   case final Subclass value:
///     return ...;
///   case final Subclass2 value:
///     return ...;
/// }
/// ```

@optionalTypeArgs TResult map<TResult extends Object?>({required TResult Function( PqzReceivedFrom_Shield value)  shield,required TResult Function( PqzReceivedFrom_Transfer value)  transfer,required TResult Function( PqzReceivedFrom_Pool value)  pool,required TResult Function( PqzReceivedFrom_Unresolved value)  unresolved,}){
final _that = this;
switch (_that) {
case PqzReceivedFrom_Shield():
return shield(_that);case PqzReceivedFrom_Transfer():
return transfer(_that);case PqzReceivedFrom_Pool():
return pool(_that);case PqzReceivedFrom_Unresolved():
return unresolved(_that);}
}
/// A variant of `map` that fallback to returning `null`.
///
/// It is equivalent to doing:
/// ```dart
/// switch (sealedClass) {
///   case final Subclass value:
///     return ...;
///   case _:
///     return null;
/// }
/// ```

@optionalTypeArgs TResult? mapOrNull<TResult extends Object?>({TResult? Function( PqzReceivedFrom_Shield value)?  shield,TResult? Function( PqzReceivedFrom_Transfer value)?  transfer,TResult? Function( PqzReceivedFrom_Pool value)?  pool,TResult? Function( PqzReceivedFrom_Unresolved value)?  unresolved,}){
final _that = this;
switch (_that) {
case PqzReceivedFrom_Shield() when shield != null:
return shield(_that);case PqzReceivedFrom_Transfer() when transfer != null:
return transfer(_that);case PqzReceivedFrom_Pool() when pool != null:
return pool(_that);case PqzReceivedFrom_Unresolved() when unresolved != null:
return unresolved(_that);case _:
  return null;

}
}
/// A variant of `when` that fallback to an `orElse` callback.
///
/// It is equivalent to doing:
/// ```dart
/// switch (sealedClass) {
///   case Subclass(:final field):
///     return ...;
///   case _:
///     return orElse();
/// }
/// ```

@optionalTypeArgs TResult maybeWhen<TResult extends Object?>({TResult Function( List<PqzShieldPayer> payers,  int total)?  shield,TResult Function( String entryRef,  String fromUa,  BigInt sendCounter,  int leg,  PqzReceivedTax? tax)?  transfer,TResult Function( String entryRef,  String nullifier,  PqzReceivedTax? tax)?  pool,TResult Function( String blob)?  unresolved,required TResult orElse(),}) {final _that = this;
switch (_that) {
case PqzReceivedFrom_Shield() when shield != null:
return shield(_that.payers,_that.total);case PqzReceivedFrom_Transfer() when transfer != null:
return transfer(_that.entryRef,_that.fromUa,_that.sendCounter,_that.leg,_that.tax);case PqzReceivedFrom_Pool() when pool != null:
return pool(_that.entryRef,_that.nullifier,_that.tax);case PqzReceivedFrom_Unresolved() when unresolved != null:
return unresolved(_that.blob);case _:
  return orElse();

}
}
/// A `switch`-like method, using callbacks.
///
/// As opposed to `map`, this offers destructuring.
/// It is equivalent to doing:
/// ```dart
/// switch (sealedClass) {
///   case Subclass(:final field):
///     return ...;
///   case Subclass2(:final field2):
///     return ...;
/// }
/// ```

@optionalTypeArgs TResult when<TResult extends Object?>({required TResult Function( List<PqzShieldPayer> payers,  int total)  shield,required TResult Function( String entryRef,  String fromUa,  BigInt sendCounter,  int leg,  PqzReceivedTax? tax)  transfer,required TResult Function( String entryRef,  String nullifier,  PqzReceivedTax? tax)  pool,required TResult Function( String blob)  unresolved,}) {final _that = this;
switch (_that) {
case PqzReceivedFrom_Shield():
return shield(_that.payers,_that.total);case PqzReceivedFrom_Transfer():
return transfer(_that.entryRef,_that.fromUa,_that.sendCounter,_that.leg,_that.tax);case PqzReceivedFrom_Pool():
return pool(_that.entryRef,_that.nullifier,_that.tax);case PqzReceivedFrom_Unresolved():
return unresolved(_that.blob);}
}
/// A variant of `when` that fallback to returning `null`
///
/// It is equivalent to doing:
/// ```dart
/// switch (sealedClass) {
///   case Subclass(:final field):
///     return ...;
///   case _:
///     return null;
/// }
/// ```

@optionalTypeArgs TResult? whenOrNull<TResult extends Object?>({TResult? Function( List<PqzShieldPayer> payers,  int total)?  shield,TResult? Function( String entryRef,  String fromUa,  BigInt sendCounter,  int leg,  PqzReceivedTax? tax)?  transfer,TResult? Function( String entryRef,  String nullifier,  PqzReceivedTax? tax)?  pool,TResult? Function( String blob)?  unresolved,}) {final _that = this;
switch (_that) {
case PqzReceivedFrom_Shield() when shield != null:
return shield(_that.payers,_that.total);case PqzReceivedFrom_Transfer() when transfer != null:
return transfer(_that.entryRef,_that.fromUa,_that.sendCounter,_that.leg,_that.tax);case PqzReceivedFrom_Pool() when pool != null:
return pool(_that.entryRef,_that.nullifier,_that.tax);case PqzReceivedFrom_Unresolved() when unresolved != null:
return unresolved(_that.blob);case _:
  return null;

}
}

}

/// @nodoc


class PqzReceivedFrom_Shield extends PqzReceivedFrom {
  const PqzReceivedFrom_Shield({required  List<PqzShieldPayer> payers, required this.total}): _payers = payers,super._();
  

 final  List<PqzShieldPayer> _payers;
 List<PqzShieldPayer> get payers {
  if (_payers is EqualUnmodifiableListView) return _payers;
  // ignore: implicit_dynamic_type
  return EqualUnmodifiableListView(_payers);
}

 final  int total;

/// Create a copy of PqzReceivedFrom
/// with the given fields replaced by the non-null parameter values.
@JsonKey(includeFromJson: false, includeToJson: false)
@pragma('vm:prefer-inline')
$PqzReceivedFrom_ShieldCopyWith<PqzReceivedFrom_Shield> get copyWith => _$PqzReceivedFrom_ShieldCopyWithImpl<PqzReceivedFrom_Shield>(this, _$identity);



@override
bool operator ==(Object other) {
    return identical(this, other) || (other.runtimeType == runtimeType&&other is PqzReceivedFrom_Shield&&const DeepCollectionEquality().equals(other.payers, _payers)&&(identical(other.total, total) || other.total == total));
}


@override
int get hashCode {
    return Object.hash(runtimeType,const DeepCollectionEquality().hash(_payers),total);
}

@override
String toString() {
    return 'PqzReceivedFrom.shield(payers: $payers, total: $total)';
}


}

/// @nodoc
abstract mixin class $PqzReceivedFrom_ShieldCopyWith<$Res> implements $PqzReceivedFromCopyWith<$Res> {
  factory $PqzReceivedFrom_ShieldCopyWith(PqzReceivedFrom_Shield value, $Res Function(PqzReceivedFrom_Shield) _then) = _$PqzReceivedFrom_ShieldCopyWithImpl;
@useResult
$Res call({
 List<PqzShieldPayer> payers, int total
});




}
/// @nodoc
class _$PqzReceivedFrom_ShieldCopyWithImpl<$Res>
    implements $PqzReceivedFrom_ShieldCopyWith<$Res> {
  _$PqzReceivedFrom_ShieldCopyWithImpl(this._self, this._then);

  final PqzReceivedFrom_Shield _self;
  final $Res Function(PqzReceivedFrom_Shield) _then;

/// Create a copy of PqzReceivedFrom
/// with the given fields replaced by the non-null parameter values.
@pragma('vm:prefer-inline') $Res call({Object? payers = null,Object? total = null,}) {
  return _then(PqzReceivedFrom_Shield(
payers: null == payers ? _self._payers : payers // ignore: cast_nullable_to_non_nullable
as List<PqzShieldPayer>,total: null == total ? _self.total : total // ignore: cast_nullable_to_non_nullable
as int,
  ));
}


}

/// @nodoc


class PqzReceivedFrom_Transfer extends PqzReceivedFrom {
  const PqzReceivedFrom_Transfer({required this.entryRef, required this.fromUa, required this.sendCounter, required this.leg, this.tax}): super._();
  

 final  String entryRef;
 final  String fromUa;
 final  BigInt sendCounter;
 final  int leg;
 final  PqzReceivedTax? tax;

/// Create a copy of PqzReceivedFrom
/// with the given fields replaced by the non-null parameter values.
@JsonKey(includeFromJson: false, includeToJson: false)
@pragma('vm:prefer-inline')
$PqzReceivedFrom_TransferCopyWith<PqzReceivedFrom_Transfer> get copyWith => _$PqzReceivedFrom_TransferCopyWithImpl<PqzReceivedFrom_Transfer>(this, _$identity);



@override
bool operator ==(Object other) {
    return identical(this, other) || (other.runtimeType == runtimeType&&other is PqzReceivedFrom_Transfer&&(identical(other.entryRef, entryRef) || other.entryRef == entryRef)&&(identical(other.fromUa, fromUa) || other.fromUa == fromUa)&&(identical(other.sendCounter, sendCounter) || other.sendCounter == sendCounter)&&(identical(other.leg, leg) || other.leg == leg)&&(identical(other.tax, tax) || other.tax == tax));
}


@override
int get hashCode {
    return Object.hash(runtimeType,entryRef,fromUa,sendCounter,leg,tax);
}

@override
String toString() {
    return 'PqzReceivedFrom.transfer(entryRef: $entryRef, fromUa: $fromUa, sendCounter: $sendCounter, leg: $leg, tax: $tax)';
}


}

/// @nodoc
abstract mixin class $PqzReceivedFrom_TransferCopyWith<$Res> implements $PqzReceivedFromCopyWith<$Res> {
  factory $PqzReceivedFrom_TransferCopyWith(PqzReceivedFrom_Transfer value, $Res Function(PqzReceivedFrom_Transfer) _then) = _$PqzReceivedFrom_TransferCopyWithImpl;
@useResult
$Res call({
 String entryRef, String fromUa, BigInt sendCounter, int leg, PqzReceivedTax? tax
});




}
/// @nodoc
class _$PqzReceivedFrom_TransferCopyWithImpl<$Res>
    implements $PqzReceivedFrom_TransferCopyWith<$Res> {
  _$PqzReceivedFrom_TransferCopyWithImpl(this._self, this._then);

  final PqzReceivedFrom_Transfer _self;
  final $Res Function(PqzReceivedFrom_Transfer) _then;

/// Create a copy of PqzReceivedFrom
/// with the given fields replaced by the non-null parameter values.
@pragma('vm:prefer-inline') $Res call({Object? entryRef = null,Object? fromUa = null,Object? sendCounter = null,Object? leg = null,Object? tax = freezed,}) {
  return _then(PqzReceivedFrom_Transfer(
entryRef: null == entryRef ? _self.entryRef : entryRef // ignore: cast_nullable_to_non_nullable
as String,fromUa: null == fromUa ? _self.fromUa : fromUa // ignore: cast_nullable_to_non_nullable
as String,sendCounter: null == sendCounter ? _self.sendCounter : sendCounter // ignore: cast_nullable_to_non_nullable
as BigInt,leg: null == leg ? _self.leg : leg // ignore: cast_nullable_to_non_nullable
as int,tax: freezed == tax ? _self.tax : tax // ignore: cast_nullable_to_non_nullable
as PqzReceivedTax?,
  ));
}


}

/// @nodoc


class PqzReceivedFrom_Pool extends PqzReceivedFrom {
  const PqzReceivedFrom_Pool({required this.entryRef, required this.nullifier, this.tax}): super._();
  

 final  String entryRef;
 final  String nullifier;
 final  PqzReceivedTax? tax;

/// Create a copy of PqzReceivedFrom
/// with the given fields replaced by the non-null parameter values.
@JsonKey(includeFromJson: false, includeToJson: false)
@pragma('vm:prefer-inline')
$PqzReceivedFrom_PoolCopyWith<PqzReceivedFrom_Pool> get copyWith => _$PqzReceivedFrom_PoolCopyWithImpl<PqzReceivedFrom_Pool>(this, _$identity);



@override
bool operator ==(Object other) {
    return identical(this, other) || (other.runtimeType == runtimeType&&other is PqzReceivedFrom_Pool&&(identical(other.entryRef, entryRef) || other.entryRef == entryRef)&&(identical(other.nullifier, nullifier) || other.nullifier == nullifier)&&(identical(other.tax, tax) || other.tax == tax));
}


@override
int get hashCode {
    return Object.hash(runtimeType,entryRef,nullifier,tax);
}

@override
String toString() {
    return 'PqzReceivedFrom.pool(entryRef: $entryRef, nullifier: $nullifier, tax: $tax)';
}


}

/// @nodoc
abstract mixin class $PqzReceivedFrom_PoolCopyWith<$Res> implements $PqzReceivedFromCopyWith<$Res> {
  factory $PqzReceivedFrom_PoolCopyWith(PqzReceivedFrom_Pool value, $Res Function(PqzReceivedFrom_Pool) _then) = _$PqzReceivedFrom_PoolCopyWithImpl;
@useResult
$Res call({
 String entryRef, String nullifier, PqzReceivedTax? tax
});




}
/// @nodoc
class _$PqzReceivedFrom_PoolCopyWithImpl<$Res>
    implements $PqzReceivedFrom_PoolCopyWith<$Res> {
  _$PqzReceivedFrom_PoolCopyWithImpl(this._self, this._then);

  final PqzReceivedFrom_Pool _self;
  final $Res Function(PqzReceivedFrom_Pool) _then;

/// Create a copy of PqzReceivedFrom
/// with the given fields replaced by the non-null parameter values.
@pragma('vm:prefer-inline') $Res call({Object? entryRef = null,Object? nullifier = null,Object? tax = freezed,}) {
  return _then(PqzReceivedFrom_Pool(
entryRef: null == entryRef ? _self.entryRef : entryRef // ignore: cast_nullable_to_non_nullable
as String,nullifier: null == nullifier ? _self.nullifier : nullifier // ignore: cast_nullable_to_non_nullable
as String,tax: freezed == tax ? _self.tax : tax // ignore: cast_nullable_to_non_nullable
as PqzReceivedTax?,
  ));
}


}

/// @nodoc


class PqzReceivedFrom_Unresolved extends PqzReceivedFrom {
  const PqzReceivedFrom_Unresolved({required this.blob}): super._();
  

 final  String blob;

/// Create a copy of PqzReceivedFrom
/// with the given fields replaced by the non-null parameter values.
@JsonKey(includeFromJson: false, includeToJson: false)
@pragma('vm:prefer-inline')
$PqzReceivedFrom_UnresolvedCopyWith<PqzReceivedFrom_Unresolved> get copyWith => _$PqzReceivedFrom_UnresolvedCopyWithImpl<PqzReceivedFrom_Unresolved>(this, _$identity);



@override
bool operator ==(Object other) {
    return identical(this, other) || (other.runtimeType == runtimeType&&other is PqzReceivedFrom_Unresolved&&(identical(other.blob, blob) || other.blob == blob));
}


@override
int get hashCode {
    return Object.hash(runtimeType,blob);
}

@override
String toString() {
    return 'PqzReceivedFrom.unresolved(blob: $blob)';
}


}

/// @nodoc
abstract mixin class $PqzReceivedFrom_UnresolvedCopyWith<$Res> implements $PqzReceivedFromCopyWith<$Res> {
  factory $PqzReceivedFrom_UnresolvedCopyWith(PqzReceivedFrom_Unresolved value, $Res Function(PqzReceivedFrom_Unresolved) _then) = _$PqzReceivedFrom_UnresolvedCopyWithImpl;
@useResult
$Res call({
 String blob
});




}
/// @nodoc
class _$PqzReceivedFrom_UnresolvedCopyWithImpl<$Res>
    implements $PqzReceivedFrom_UnresolvedCopyWith<$Res> {
  _$PqzReceivedFrom_UnresolvedCopyWithImpl(this._self, this._then);

  final PqzReceivedFrom_Unresolved _self;
  final $Res Function(PqzReceivedFrom_Unresolved) _then;

/// Create a copy of PqzReceivedFrom
/// with the given fields replaced by the non-null parameter values.
@pragma('vm:prefer-inline') $Res call({Object? blob = null,}) {
  return _then(PqzReceivedFrom_Unresolved(
blob: null == blob ? _self.blob : blob // ignore: cast_nullable_to_non_nullable
as String,
  ));
}


}

/// @nodoc
mixin _$PqzTaxPay {





@override
bool operator ==(Object other) {
    return identical(this, other) || (other.runtimeType == runtimeType&&other is PqzTaxPay);
}


@override
int get hashCode => runtimeType.hashCode;

@override
String toString() {
    return 'PqzTaxPay()';
}


}

/// @nodoc
class $PqzTaxPayCopyWith<$Res>  {
$PqzTaxPayCopyWith(PqzTaxPay _, $Res Function(PqzTaxPay) __);
}


/// Adds pattern-matching-related methods to [PqzTaxPay].
extension PqzTaxPayPatterns on PqzTaxPay {
/// A variant of `map` that fallback to returning `orElse`.
///
/// It is equivalent to doing:
/// ```dart
/// switch (sealedClass) {
///   case final Subclass value:
///     return ...;
///   case _:
///     return orElse();
/// }
/// ```

@optionalTypeArgs TResult maybeMap<TResult extends Object?>({TResult Function( PqzTaxPay_Amounts value)?  amounts,TResult Function( PqzTaxPay_Invoice value)?  invoice,required TResult orElse(),}){
final _that = this;
switch (_that) {
case PqzTaxPay_Amounts() when amounts != null:
return amounts(_that);case PqzTaxPay_Invoice() when invoice != null:
return invoice(_that);case _:
  return orElse();

}
}
/// A `switch`-like method, using callbacks.
///
/// Callbacks receives the raw object, upcasted.
/// It is equivalent to doing:
/// ```dart
/// switch (sealedClass) {
///   case final Subclass value:
///     return ...;
///   case final Subclass2 value:
///     return ...;
/// }
/// ```

@optionalTypeArgs TResult map<TResult extends Object?>({required TResult Function( PqzTaxPay_Amounts value)  amounts,required TResult Function( PqzTaxPay_Invoice value)  invoice,}){
final _that = this;
switch (_that) {
case PqzTaxPay_Amounts():
return amounts(_that);case PqzTaxPay_Invoice():
return invoice(_that);}
}
/// A variant of `map` that fallback to returning `null`.
///
/// It is equivalent to doing:
/// ```dart
/// switch (sealedClass) {
///   case final Subclass value:
///     return ...;
///   case _:
///     return null;
/// }
/// ```

@optionalTypeArgs TResult? mapOrNull<TResult extends Object?>({TResult? Function( PqzTaxPay_Amounts value)?  amounts,TResult? Function( PqzTaxPay_Invoice value)?  invoice,}){
final _that = this;
switch (_that) {
case PqzTaxPay_Amounts() when amounts != null:
return amounts(_that);case PqzTaxPay_Invoice() when invoice != null:
return invoice(_that);case _:
  return null;

}
}
/// A variant of `when` that fallback to an `orElse` callback.
///
/// It is equivalent to doing:
/// ```dart
/// switch (sealedClass) {
///   case Subclass(:final field):
///     return ...;
///   case _:
///     return orElse();
/// }
/// ```

@optionalTypeArgs TResult maybeWhen<TResult extends Object?>({TResult Function( String payee,  String net,  String tax,  int class_)?  amounts,TResult Function( IssuedInvoice invoice,  InvoiceChoice choice)?  invoice,required TResult orElse(),}) {final _that = this;
switch (_that) {
case PqzTaxPay_Amounts() when amounts != null:
return amounts(_that.payee,_that.net,_that.tax,_that.class_);case PqzTaxPay_Invoice() when invoice != null:
return invoice(_that.invoice,_that.choice);case _:
  return orElse();

}
}
/// A `switch`-like method, using callbacks.
///
/// As opposed to `map`, this offers destructuring.
/// It is equivalent to doing:
/// ```dart
/// switch (sealedClass) {
///   case Subclass(:final field):
///     return ...;
///   case Subclass2(:final field2):
///     return ...;
/// }
/// ```

@optionalTypeArgs TResult when<TResult extends Object?>({required TResult Function( String payee,  String net,  String tax,  int class_)  amounts,required TResult Function( IssuedInvoice invoice,  InvoiceChoice choice)  invoice,}) {final _that = this;
switch (_that) {
case PqzTaxPay_Amounts():
return amounts(_that.payee,_that.net,_that.tax,_that.class_);case PqzTaxPay_Invoice():
return invoice(_that.invoice,_that.choice);}
}
/// A variant of `when` that fallback to returning `null`
///
/// It is equivalent to doing:
/// ```dart
/// switch (sealedClass) {
///   case Subclass(:final field):
///     return ...;
///   case _:
///     return null;
/// }
/// ```

@optionalTypeArgs TResult? whenOrNull<TResult extends Object?>({TResult? Function( String payee,  String net,  String tax,  int class_)?  amounts,TResult? Function( IssuedInvoice invoice,  InvoiceChoice choice)?  invoice,}) {final _that = this;
switch (_that) {
case PqzTaxPay_Amounts() when amounts != null:
return amounts(_that.payee,_that.net,_that.tax,_that.class_);case PqzTaxPay_Invoice() when invoice != null:
return invoice(_that.invoice,_that.choice);case _:
  return null;

}
}

}

/// @nodoc


class PqzTaxPay_Amounts extends PqzTaxPay {
  const PqzTaxPay_Amounts({required this.payee, required this.net, required this.tax, required this.class_}): super._();
  

 final  String payee;
 final  String net;
 final  String tax;
 final  int class_;

/// Create a copy of PqzTaxPay
/// with the given fields replaced by the non-null parameter values.
@JsonKey(includeFromJson: false, includeToJson: false)
@pragma('vm:prefer-inline')
$PqzTaxPay_AmountsCopyWith<PqzTaxPay_Amounts> get copyWith => _$PqzTaxPay_AmountsCopyWithImpl<PqzTaxPay_Amounts>(this, _$identity);



@override
bool operator ==(Object other) {
    return identical(this, other) || (other.runtimeType == runtimeType&&other is PqzTaxPay_Amounts&&(identical(other.payee, payee) || other.payee == payee)&&(identical(other.net, net) || other.net == net)&&(identical(other.tax, tax) || other.tax == tax)&&(identical(other.class_, class_) || other.class_ == class_));
}


@override
int get hashCode {
    return Object.hash(runtimeType,payee,net,tax,class_);
}

@override
String toString() {
    return 'PqzTaxPay.amounts(payee: $payee, net: $net, tax: $tax, class_: $class_)';
}


}

/// @nodoc
abstract mixin class $PqzTaxPay_AmountsCopyWith<$Res> implements $PqzTaxPayCopyWith<$Res> {
  factory $PqzTaxPay_AmountsCopyWith(PqzTaxPay_Amounts value, $Res Function(PqzTaxPay_Amounts) _then) = _$PqzTaxPay_AmountsCopyWithImpl;
@useResult
$Res call({
 String payee, String net, String tax, int class_
});




}
/// @nodoc
class _$PqzTaxPay_AmountsCopyWithImpl<$Res>
    implements $PqzTaxPay_AmountsCopyWith<$Res> {
  _$PqzTaxPay_AmountsCopyWithImpl(this._self, this._then);

  final PqzTaxPay_Amounts _self;
  final $Res Function(PqzTaxPay_Amounts) _then;

/// Create a copy of PqzTaxPay
/// with the given fields replaced by the non-null parameter values.
@pragma('vm:prefer-inline') $Res call({Object? payee = null,Object? net = null,Object? tax = null,Object? class_ = null,}) {
  return _then(PqzTaxPay_Amounts(
payee: null == payee ? _self.payee : payee // ignore: cast_nullable_to_non_nullable
as String,net: null == net ? _self.net : net // ignore: cast_nullable_to_non_nullable
as String,tax: null == tax ? _self.tax : tax // ignore: cast_nullable_to_non_nullable
as String,class_: null == class_ ? _self.class_ : class_ // ignore: cast_nullable_to_non_nullable
as int,
  ));
}


}

/// @nodoc


class PqzTaxPay_Invoice extends PqzTaxPay {
  const PqzTaxPay_Invoice({required this.invoice, required this.choice}): super._();
  

 final  IssuedInvoice invoice;
 final  InvoiceChoice choice;

/// Create a copy of PqzTaxPay
/// with the given fields replaced by the non-null parameter values.
@JsonKey(includeFromJson: false, includeToJson: false)
@pragma('vm:prefer-inline')
$PqzTaxPay_InvoiceCopyWith<PqzTaxPay_Invoice> get copyWith => _$PqzTaxPay_InvoiceCopyWithImpl<PqzTaxPay_Invoice>(this, _$identity);



@override
bool operator ==(Object other) {
    return identical(this, other) || (other.runtimeType == runtimeType&&other is PqzTaxPay_Invoice&&(identical(other.invoice, invoice) || other.invoice == invoice)&&(identical(other.choice, choice) || other.choice == choice));
}


@override
int get hashCode {
    return Object.hash(runtimeType,invoice,choice);
}

@override
String toString() {
    return 'PqzTaxPay.invoice(invoice: $invoice, choice: $choice)';
}


}

/// @nodoc
abstract mixin class $PqzTaxPay_InvoiceCopyWith<$Res> implements $PqzTaxPayCopyWith<$Res> {
  factory $PqzTaxPay_InvoiceCopyWith(PqzTaxPay_Invoice value, $Res Function(PqzTaxPay_Invoice) _then) = _$PqzTaxPay_InvoiceCopyWithImpl;
@useResult
$Res call({
 IssuedInvoice invoice, InvoiceChoice choice
});




}
/// @nodoc
class _$PqzTaxPay_InvoiceCopyWithImpl<$Res>
    implements $PqzTaxPay_InvoiceCopyWith<$Res> {
  _$PqzTaxPay_InvoiceCopyWithImpl(this._self, this._then);

  final PqzTaxPay_Invoice _self;
  final $Res Function(PqzTaxPay_Invoice) _then;

/// Create a copy of PqzTaxPay
/// with the given fields replaced by the non-null parameter values.
@pragma('vm:prefer-inline') $Res call({Object? invoice = null,Object? choice = null,}) {
  return _then(PqzTaxPay_Invoice(
invoice: null == invoice ? _self.invoice : invoice // ignore: cast_nullable_to_non_nullable
as IssuedInvoice,choice: null == choice ? _self.choice : choice // ignore: cast_nullable_to_non_nullable
as InvoiceChoice,
  ));
}


}

/// @nodoc
mixin _$ZetherAuditLine {





@override
bool operator ==(Object other) {
    return identical(this, other) || (other.runtimeType == runtimeType&&other is ZetherAuditLine);
}


@override
int get hashCode => runtimeType.hashCode;

@override
String toString() {
    return 'ZetherAuditLine()';
}


}

/// @nodoc
class $ZetherAuditLineCopyWith<$Res>  {
$ZetherAuditLineCopyWith(ZetherAuditLine _, $Res Function(ZetherAuditLine) __);
}


/// Adds pattern-matching-related methods to [ZetherAuditLine].
extension ZetherAuditLinePatterns on ZetherAuditLine {
/// A variant of `map` that fallback to returning `orElse`.
///
/// It is equivalent to doing:
/// ```dart
/// switch (sealedClass) {
///   case final Subclass value:
///     return ...;
///   case _:
///     return orElse();
/// }
/// ```

@optionalTypeArgs TResult maybeMap<TResult extends Object?>({TResult Function( ZetherAuditLine_Shared value)?  shared,TResult Function( ZetherAuditLine_Listed value)?  listed,required TResult orElse(),}){
final _that = this;
switch (_that) {
case ZetherAuditLine_Shared() when shared != null:
return shared(_that);case ZetherAuditLine_Listed() when listed != null:
return listed(_that);case _:
  return orElse();

}
}
/// A `switch`-like method, using callbacks.
///
/// Callbacks receives the raw object, upcasted.
/// It is equivalent to doing:
/// ```dart
/// switch (sealedClass) {
///   case final Subclass value:
///     return ...;
///   case final Subclass2 value:
///     return ...;
/// }
/// ```

@optionalTypeArgs TResult map<TResult extends Object?>({required TResult Function( ZetherAuditLine_Shared value)  shared,required TResult Function( ZetherAuditLine_Listed value)  listed,}){
final _that = this;
switch (_that) {
case ZetherAuditLine_Shared():
return shared(_that);case ZetherAuditLine_Listed():
return listed(_that);}
}
/// A variant of `map` that fallback to returning `null`.
///
/// It is equivalent to doing:
/// ```dart
/// switch (sealedClass) {
///   case final Subclass value:
///     return ...;
///   case _:
///     return null;
/// }
/// ```

@optionalTypeArgs TResult? mapOrNull<TResult extends Object?>({TResult? Function( ZetherAuditLine_Shared value)?  shared,TResult? Function( ZetherAuditLine_Listed value)?  listed,}){
final _that = this;
switch (_that) {
case ZetherAuditLine_Shared() when shared != null:
return shared(_that);case ZetherAuditLine_Listed() when listed != null:
return listed(_that);case _:
  return null;

}
}
/// A variant of `when` that fallback to an `orElse` callback.
///
/// It is equivalent to doing:
/// ```dart
/// switch (sealedClass) {
///   case Subclass(:final field):
///     return ...;
///   case _:
///     return orElse();
/// }
/// ```

@optionalTypeArgs TResult maybeWhen<TResult extends Object?>({TResult Function( BigInt epoch)?  shared,TResult Function()?  listed,required TResult orElse(),}) {final _that = this;
switch (_that) {
case ZetherAuditLine_Shared() when shared != null:
return shared(_that.epoch);case ZetherAuditLine_Listed() when listed != null:
return listed();case _:
  return orElse();

}
}
/// A `switch`-like method, using callbacks.
///
/// As opposed to `map`, this offers destructuring.
/// It is equivalent to doing:
/// ```dart
/// switch (sealedClass) {
///   case Subclass(:final field):
///     return ...;
///   case Subclass2(:final field2):
///     return ...;
/// }
/// ```

@optionalTypeArgs TResult when<TResult extends Object?>({required TResult Function( BigInt epoch)  shared,required TResult Function()  listed,}) {final _that = this;
switch (_that) {
case ZetherAuditLine_Shared():
return shared(_that.epoch);case ZetherAuditLine_Listed():
return listed();}
}
/// A variant of `when` that fallback to returning `null`
///
/// It is equivalent to doing:
/// ```dart
/// switch (sealedClass) {
///   case Subclass(:final field):
///     return ...;
///   case _:
///     return null;
/// }
/// ```

@optionalTypeArgs TResult? whenOrNull<TResult extends Object?>({TResult? Function( BigInt epoch)?  shared,TResult? Function()?  listed,}) {final _that = this;
switch (_that) {
case ZetherAuditLine_Shared() when shared != null:
return shared(_that.epoch);case ZetherAuditLine_Listed() when listed != null:
return listed();case _:
  return null;

}
}

}

/// @nodoc


class ZetherAuditLine_Shared extends ZetherAuditLine {
  const ZetherAuditLine_Shared({required this.epoch}): super._();
  

 final  BigInt epoch;

/// Create a copy of ZetherAuditLine
/// with the given fields replaced by the non-null parameter values.
@JsonKey(includeFromJson: false, includeToJson: false)
@pragma('vm:prefer-inline')
$ZetherAuditLine_SharedCopyWith<ZetherAuditLine_Shared> get copyWith => _$ZetherAuditLine_SharedCopyWithImpl<ZetherAuditLine_Shared>(this, _$identity);



@override
bool operator ==(Object other) {
    return identical(this, other) || (other.runtimeType == runtimeType&&other is ZetherAuditLine_Shared&&(identical(other.epoch, epoch) || other.epoch == epoch));
}


@override
int get hashCode {
    return Object.hash(runtimeType,epoch);
}

@override
String toString() {
    return 'ZetherAuditLine.shared(epoch: $epoch)';
}


}

/// @nodoc
abstract mixin class $ZetherAuditLine_SharedCopyWith<$Res> implements $ZetherAuditLineCopyWith<$Res> {
  factory $ZetherAuditLine_SharedCopyWith(ZetherAuditLine_Shared value, $Res Function(ZetherAuditLine_Shared) _then) = _$ZetherAuditLine_SharedCopyWithImpl;
@useResult
$Res call({
 BigInt epoch
});




}
/// @nodoc
class _$ZetherAuditLine_SharedCopyWithImpl<$Res>
    implements $ZetherAuditLine_SharedCopyWith<$Res> {
  _$ZetherAuditLine_SharedCopyWithImpl(this._self, this._then);

  final ZetherAuditLine_Shared _self;
  final $Res Function(ZetherAuditLine_Shared) _then;

/// Create a copy of ZetherAuditLine
/// with the given fields replaced by the non-null parameter values.
@pragma('vm:prefer-inline') $Res call({Object? epoch = null,}) {
  return _then(ZetherAuditLine_Shared(
epoch: null == epoch ? _self.epoch : epoch // ignore: cast_nullable_to_non_nullable
as BigInt,
  ));
}


}

/// @nodoc


class ZetherAuditLine_Listed extends ZetherAuditLine {
  const ZetherAuditLine_Listed(): super._();
  






@override
bool operator ==(Object other) {
    return identical(this, other) || (other.runtimeType == runtimeType&&other is ZetherAuditLine_Listed);
}


@override
int get hashCode => runtimeType.hashCode;

@override
String toString() {
    return 'ZetherAuditLine.listed()';
}


}




/// @nodoc
mixin _$ZetherAuditPaid {





@override
bool operator ==(Object other) {
    return identical(this, other) || (other.runtimeType == runtimeType&&other is ZetherAuditPaid);
}


@override
int get hashCode => runtimeType.hashCode;

@override
String toString() {
    return 'ZetherAuditPaid()';
}


}

/// @nodoc
class $ZetherAuditPaidCopyWith<$Res>  {
$ZetherAuditPaidCopyWith(ZetherAuditPaid _, $Res Function(ZetherAuditPaid) __);
}


/// Adds pattern-matching-related methods to [ZetherAuditPaid].
extension ZetherAuditPaidPatterns on ZetherAuditPaid {
/// A variant of `map` that fallback to returning `orElse`.
///
/// It is equivalent to doing:
/// ```dart
/// switch (sealedClass) {
///   case final Subclass value:
///     return ...;
///   case _:
///     return orElse();
/// }
/// ```

@optionalTypeArgs TResult maybeMap<TResult extends Object?>({TResult Function( ZetherAuditPaid_Account value)?  account,TResult Function( ZetherAuditPaid_Pool value)?  pool,required TResult orElse(),}){
final _that = this;
switch (_that) {
case ZetherAuditPaid_Account() when account != null:
return account(_that);case ZetherAuditPaid_Pool() when pool != null:
return pool(_that);case _:
  return orElse();

}
}
/// A `switch`-like method, using callbacks.
///
/// Callbacks receives the raw object, upcasted.
/// It is equivalent to doing:
/// ```dart
/// switch (sealedClass) {
///   case final Subclass value:
///     return ...;
///   case final Subclass2 value:
///     return ...;
/// }
/// ```

@optionalTypeArgs TResult map<TResult extends Object?>({required TResult Function( ZetherAuditPaid_Account value)  account,required TResult Function( ZetherAuditPaid_Pool value)  pool,}){
final _that = this;
switch (_that) {
case ZetherAuditPaid_Account():
return account(_that);case ZetherAuditPaid_Pool():
return pool(_that);}
}
/// A variant of `map` that fallback to returning `null`.
///
/// It is equivalent to doing:
/// ```dart
/// switch (sealedClass) {
///   case final Subclass value:
///     return ...;
///   case _:
///     return null;
/// }
/// ```

@optionalTypeArgs TResult? mapOrNull<TResult extends Object?>({TResult? Function( ZetherAuditPaid_Account value)?  account,TResult? Function( ZetherAuditPaid_Pool value)?  pool,}){
final _that = this;
switch (_that) {
case ZetherAuditPaid_Account() when account != null:
return account(_that);case ZetherAuditPaid_Pool() when pool != null:
return pool(_that);case _:
  return null;

}
}
/// A variant of `when` that fallback to an `orElse` callback.
///
/// It is equivalent to doing:
/// ```dart
/// switch (sealedClass) {
///   case Subclass(:final field):
///     return ...;
///   case _:
///     return orElse();
/// }
/// ```

@optionalTypeArgs TResult maybeWhen<TResult extends Object?>({TResult Function( String ua)?  account,TResult Function()?  pool,required TResult orElse(),}) {final _that = this;
switch (_that) {
case ZetherAuditPaid_Account() when account != null:
return account(_that.ua);case ZetherAuditPaid_Pool() when pool != null:
return pool();case _:
  return orElse();

}
}
/// A `switch`-like method, using callbacks.
///
/// As opposed to `map`, this offers destructuring.
/// It is equivalent to doing:
/// ```dart
/// switch (sealedClass) {
///   case Subclass(:final field):
///     return ...;
///   case Subclass2(:final field2):
///     return ...;
/// }
/// ```

@optionalTypeArgs TResult when<TResult extends Object?>({required TResult Function( String ua)  account,required TResult Function()  pool,}) {final _that = this;
switch (_that) {
case ZetherAuditPaid_Account():
return account(_that.ua);case ZetherAuditPaid_Pool():
return pool();}
}
/// A variant of `when` that fallback to returning `null`
///
/// It is equivalent to doing:
/// ```dart
/// switch (sealedClass) {
///   case Subclass(:final field):
///     return ...;
///   case _:
///     return null;
/// }
/// ```

@optionalTypeArgs TResult? whenOrNull<TResult extends Object?>({TResult? Function( String ua)?  account,TResult? Function()?  pool,}) {final _that = this;
switch (_that) {
case ZetherAuditPaid_Account() when account != null:
return account(_that.ua);case ZetherAuditPaid_Pool() when pool != null:
return pool();case _:
  return null;

}
}

}

/// @nodoc


class ZetherAuditPaid_Account extends ZetherAuditPaid {
  const ZetherAuditPaid_Account({required this.ua}): super._();
  

 final  String ua;

/// Create a copy of ZetherAuditPaid
/// with the given fields replaced by the non-null parameter values.
@JsonKey(includeFromJson: false, includeToJson: false)
@pragma('vm:prefer-inline')
$ZetherAuditPaid_AccountCopyWith<ZetherAuditPaid_Account> get copyWith => _$ZetherAuditPaid_AccountCopyWithImpl<ZetherAuditPaid_Account>(this, _$identity);



@override
bool operator ==(Object other) {
    return identical(this, other) || (other.runtimeType == runtimeType&&other is ZetherAuditPaid_Account&&(identical(other.ua, ua) || other.ua == ua));
}


@override
int get hashCode {
    return Object.hash(runtimeType,ua);
}

@override
String toString() {
    return 'ZetherAuditPaid.account(ua: $ua)';
}


}

/// @nodoc
abstract mixin class $ZetherAuditPaid_AccountCopyWith<$Res> implements $ZetherAuditPaidCopyWith<$Res> {
  factory $ZetherAuditPaid_AccountCopyWith(ZetherAuditPaid_Account value, $Res Function(ZetherAuditPaid_Account) _then) = _$ZetherAuditPaid_AccountCopyWithImpl;
@useResult
$Res call({
 String ua
});




}
/// @nodoc
class _$ZetherAuditPaid_AccountCopyWithImpl<$Res>
    implements $ZetherAuditPaid_AccountCopyWith<$Res> {
  _$ZetherAuditPaid_AccountCopyWithImpl(this._self, this._then);

  final ZetherAuditPaid_Account _self;
  final $Res Function(ZetherAuditPaid_Account) _then;

/// Create a copy of ZetherAuditPaid
/// with the given fields replaced by the non-null parameter values.
@pragma('vm:prefer-inline') $Res call({Object? ua = null,}) {
  return _then(ZetherAuditPaid_Account(
ua: null == ua ? _self.ua : ua // ignore: cast_nullable_to_non_nullable
as String,
  ));
}


}

/// @nodoc


class ZetherAuditPaid_Pool extends ZetherAuditPaid {
  const ZetherAuditPaid_Pool(): super._();
  






@override
bool operator ==(Object other) {
    return identical(this, other) || (other.runtimeType == runtimeType&&other is ZetherAuditPaid_Pool);
}


@override
int get hashCode => runtimeType.hashCode;

@override
String toString() {
    return 'ZetherAuditPaid.pool()';
}


}




/// @nodoc
mixin _$ZetherAuditorOf {





@override
bool operator ==(Object other) {
    return identical(this, other) || (other.runtimeType == runtimeType&&other is ZetherAuditorOf);
}


@override
int get hashCode => runtimeType.hashCode;

@override
String toString() {
    return 'ZetherAuditorOf()';
}


}

/// @nodoc
class $ZetherAuditorOfCopyWith<$Res>  {
$ZetherAuditorOfCopyWith(ZetherAuditorOf _, $Res Function(ZetherAuditorOf) __);
}


/// Adds pattern-matching-related methods to [ZetherAuditorOf].
extension ZetherAuditorOfPatterns on ZetherAuditorOf {
/// A variant of `map` that fallback to returning `orElse`.
///
/// It is equivalent to doing:
/// ```dart
/// switch (sealedClass) {
///   case final Subclass value:
///     return ...;
///   case _:
///     return orElse();
/// }
/// ```

@optionalTypeArgs TResult maybeMap<TResult extends Object?>({TResult Function( ZetherAuditorOf_Sender value)?  sender,TResult Function( ZetherAuditorOf_Recipient value)?  recipient,TResult Function( ZetherAuditorOf_Listed value)?  listed,required TResult orElse(),}){
final _that = this;
switch (_that) {
case ZetherAuditorOf_Sender() when sender != null:
return sender(_that);case ZetherAuditorOf_Recipient() when recipient != null:
return recipient(_that);case ZetherAuditorOf_Listed() when listed != null:
return listed(_that);case _:
  return orElse();

}
}
/// A `switch`-like method, using callbacks.
///
/// Callbacks receives the raw object, upcasted.
/// It is equivalent to doing:
/// ```dart
/// switch (sealedClass) {
///   case final Subclass value:
///     return ...;
///   case final Subclass2 value:
///     return ...;
/// }
/// ```

@optionalTypeArgs TResult map<TResult extends Object?>({required TResult Function( ZetherAuditorOf_Sender value)  sender,required TResult Function( ZetherAuditorOf_Recipient value)  recipient,required TResult Function( ZetherAuditorOf_Listed value)  listed,}){
final _that = this;
switch (_that) {
case ZetherAuditorOf_Sender():
return sender(_that);case ZetherAuditorOf_Recipient():
return recipient(_that);case ZetherAuditorOf_Listed():
return listed(_that);}
}
/// A variant of `map` that fallback to returning `null`.
///
/// It is equivalent to doing:
/// ```dart
/// switch (sealedClass) {
///   case final Subclass value:
///     return ...;
///   case _:
///     return null;
/// }
/// ```

@optionalTypeArgs TResult? mapOrNull<TResult extends Object?>({TResult? Function( ZetherAuditorOf_Sender value)?  sender,TResult? Function( ZetherAuditorOf_Recipient value)?  recipient,TResult? Function( ZetherAuditorOf_Listed value)?  listed,}){
final _that = this;
switch (_that) {
case ZetherAuditorOf_Sender() when sender != null:
return sender(_that);case ZetherAuditorOf_Recipient() when recipient != null:
return recipient(_that);case ZetherAuditorOf_Listed() when listed != null:
return listed(_that);case _:
  return null;

}
}
/// A variant of `when` that fallback to an `orElse` callback.
///
/// It is equivalent to doing:
/// ```dart
/// switch (sealedClass) {
///   case Subclass(:final field):
///     return ...;
///   case _:
///     return orElse();
/// }
/// ```

@optionalTypeArgs TResult maybeWhen<TResult extends Object?>({TResult Function()?  sender,TResult Function()?  recipient,TResult Function( String ua)?  listed,required TResult orElse(),}) {final _that = this;
switch (_that) {
case ZetherAuditorOf_Sender() when sender != null:
return sender();case ZetherAuditorOf_Recipient() when recipient != null:
return recipient();case ZetherAuditorOf_Listed() when listed != null:
return listed(_that.ua);case _:
  return orElse();

}
}
/// A `switch`-like method, using callbacks.
///
/// As opposed to `map`, this offers destructuring.
/// It is equivalent to doing:
/// ```dart
/// switch (sealedClass) {
///   case Subclass(:final field):
///     return ...;
///   case Subclass2(:final field2):
///     return ...;
/// }
/// ```

@optionalTypeArgs TResult when<TResult extends Object?>({required TResult Function()  sender,required TResult Function()  recipient,required TResult Function( String ua)  listed,}) {final _that = this;
switch (_that) {
case ZetherAuditorOf_Sender():
return sender();case ZetherAuditorOf_Recipient():
return recipient();case ZetherAuditorOf_Listed():
return listed(_that.ua);}
}
/// A variant of `when` that fallback to returning `null`
///
/// It is equivalent to doing:
/// ```dart
/// switch (sealedClass) {
///   case Subclass(:final field):
///     return ...;
///   case _:
///     return null;
/// }
/// ```

@optionalTypeArgs TResult? whenOrNull<TResult extends Object?>({TResult? Function()?  sender,TResult? Function()?  recipient,TResult? Function( String ua)?  listed,}) {final _that = this;
switch (_that) {
case ZetherAuditorOf_Sender() when sender != null:
return sender();case ZetherAuditorOf_Recipient() when recipient != null:
return recipient();case ZetherAuditorOf_Listed() when listed != null:
return listed(_that.ua);case _:
  return null;

}
}

}

/// @nodoc


class ZetherAuditorOf_Sender extends ZetherAuditorOf {
  const ZetherAuditorOf_Sender(): super._();
  






@override
bool operator ==(Object other) {
    return identical(this, other) || (other.runtimeType == runtimeType&&other is ZetherAuditorOf_Sender);
}


@override
int get hashCode => runtimeType.hashCode;

@override
String toString() {
    return 'ZetherAuditorOf.sender()';
}


}




/// @nodoc


class ZetherAuditorOf_Recipient extends ZetherAuditorOf {
  const ZetherAuditorOf_Recipient(): super._();
  






@override
bool operator ==(Object other) {
    return identical(this, other) || (other.runtimeType == runtimeType&&other is ZetherAuditorOf_Recipient);
}


@override
int get hashCode => runtimeType.hashCode;

@override
String toString() {
    return 'ZetherAuditorOf.recipient()';
}


}




/// @nodoc


class ZetherAuditorOf_Listed extends ZetherAuditorOf {
  const ZetherAuditorOf_Listed({required this.ua}): super._();
  

 final  String ua;

/// Create a copy of ZetherAuditorOf
/// with the given fields replaced by the non-null parameter values.
@JsonKey(includeFromJson: false, includeToJson: false)
@pragma('vm:prefer-inline')
$ZetherAuditorOf_ListedCopyWith<ZetherAuditorOf_Listed> get copyWith => _$ZetherAuditorOf_ListedCopyWithImpl<ZetherAuditorOf_Listed>(this, _$identity);



@override
bool operator ==(Object other) {
    return identical(this, other) || (other.runtimeType == runtimeType&&other is ZetherAuditorOf_Listed&&(identical(other.ua, ua) || other.ua == ua));
}


@override
int get hashCode {
    return Object.hash(runtimeType,ua);
}

@override
String toString() {
    return 'ZetherAuditorOf.listed(ua: $ua)';
}


}

/// @nodoc
abstract mixin class $ZetherAuditorOf_ListedCopyWith<$Res> implements $ZetherAuditorOfCopyWith<$Res> {
  factory $ZetherAuditorOf_ListedCopyWith(ZetherAuditorOf_Listed value, $Res Function(ZetherAuditorOf_Listed) _then) = _$ZetherAuditorOf_ListedCopyWithImpl;
@useResult
$Res call({
 String ua
});




}
/// @nodoc
class _$ZetherAuditorOf_ListedCopyWithImpl<$Res>
    implements $ZetherAuditorOf_ListedCopyWith<$Res> {
  _$ZetherAuditorOf_ListedCopyWithImpl(this._self, this._then);

  final ZetherAuditorOf_Listed _self;
  final $Res Function(ZetherAuditorOf_Listed) _then;

/// Create a copy of ZetherAuditorOf
/// with the given fields replaced by the non-null parameter values.
@pragma('vm:prefer-inline') $Res call({Object? ua = null,}) {
  return _then(ZetherAuditorOf_Listed(
ua: null == ua ? _self.ua : ua // ignore: cast_nullable_to_non_nullable
as String,
  ));
}


}

/// @nodoc
mixin _$ZetherReceivedFrom {





@override
bool operator ==(Object other) {
    return identical(this, other) || (other.runtimeType == runtimeType&&other is ZetherReceivedFrom);
}


@override
int get hashCode => runtimeType.hashCode;

@override
String toString() {
    return 'ZetherReceivedFrom()';
}


}

/// @nodoc
class $ZetherReceivedFromCopyWith<$Res>  {
$ZetherReceivedFromCopyWith(ZetherReceivedFrom _, $Res Function(ZetherReceivedFrom) __);
}


/// Adds pattern-matching-related methods to [ZetherReceivedFrom].
extension ZetherReceivedFromPatterns on ZetherReceivedFrom {
/// A variant of `map` that fallback to returning `orElse`.
///
/// It is equivalent to doing:
/// ```dart
/// switch (sealedClass) {
///   case final Subclass value:
///     return ...;
///   case _:
///     return orElse();
/// }
/// ```

@optionalTypeArgs TResult maybeMap<TResult extends Object?>({TResult Function( ZetherReceivedFrom_Shield value)?  shield,TResult Function( ZetherReceivedFrom_Transfer value)?  transfer,TResult Function( ZetherReceivedFrom_Pool value)?  pool,TResult Function( ZetherReceivedFrom_Ragequit value)?  ragequit,TResult Function( ZetherReceivedFrom_Unresolved value)?  unresolved,TResult Function( ZetherReceivedFrom_Unopened value)?  unopened,required TResult orElse(),}){
final _that = this;
switch (_that) {
case ZetherReceivedFrom_Shield() when shield != null:
return shield(_that);case ZetherReceivedFrom_Transfer() when transfer != null:
return transfer(_that);case ZetherReceivedFrom_Pool() when pool != null:
return pool(_that);case ZetherReceivedFrom_Ragequit() when ragequit != null:
return ragequit(_that);case ZetherReceivedFrom_Unresolved() when unresolved != null:
return unresolved(_that);case ZetherReceivedFrom_Unopened() when unopened != null:
return unopened(_that);case _:
  return orElse();

}
}
/// A `switch`-like method, using callbacks.
///
/// Callbacks receives the raw object, upcasted.
/// It is equivalent to doing:
/// ```dart
/// switch (sealedClass) {
///   case final Subclass value:
///     return ...;
///   case final Subclass2 value:
///     return ...;
/// }
/// ```

@optionalTypeArgs TResult map<TResult extends Object?>({required TResult Function( ZetherReceivedFrom_Shield value)  shield,required TResult Function( ZetherReceivedFrom_Transfer value)  transfer,required TResult Function( ZetherReceivedFrom_Pool value)  pool,required TResult Function( ZetherReceivedFrom_Ragequit value)  ragequit,required TResult Function( ZetherReceivedFrom_Unresolved value)  unresolved,required TResult Function( ZetherReceivedFrom_Unopened value)  unopened,}){
final _that = this;
switch (_that) {
case ZetherReceivedFrom_Shield():
return shield(_that);case ZetherReceivedFrom_Transfer():
return transfer(_that);case ZetherReceivedFrom_Pool():
return pool(_that);case ZetherReceivedFrom_Ragequit():
return ragequit(_that);case ZetherReceivedFrom_Unresolved():
return unresolved(_that);case ZetherReceivedFrom_Unopened():
return unopened(_that);}
}
/// A variant of `map` that fallback to returning `null`.
///
/// It is equivalent to doing:
/// ```dart
/// switch (sealedClass) {
///   case final Subclass value:
///     return ...;
///   case _:
///     return null;
/// }
/// ```

@optionalTypeArgs TResult? mapOrNull<TResult extends Object?>({TResult? Function( ZetherReceivedFrom_Shield value)?  shield,TResult? Function( ZetherReceivedFrom_Transfer value)?  transfer,TResult? Function( ZetherReceivedFrom_Pool value)?  pool,TResult? Function( ZetherReceivedFrom_Ragequit value)?  ragequit,TResult? Function( ZetherReceivedFrom_Unresolved value)?  unresolved,TResult? Function( ZetherReceivedFrom_Unopened value)?  unopened,}){
final _that = this;
switch (_that) {
case ZetherReceivedFrom_Shield() when shield != null:
return shield(_that);case ZetherReceivedFrom_Transfer() when transfer != null:
return transfer(_that);case ZetherReceivedFrom_Pool() when pool != null:
return pool(_that);case ZetherReceivedFrom_Ragequit() when ragequit != null:
return ragequit(_that);case ZetherReceivedFrom_Unresolved() when unresolved != null:
return unresolved(_that);case ZetherReceivedFrom_Unopened() when unopened != null:
return unopened(_that);case _:
  return null;

}
}
/// A variant of `when` that fallback to an `orElse` callback.
///
/// It is equivalent to doing:
/// ```dart
/// switch (sealedClass) {
///   case Subclass(:final field):
///     return ...;
///   case _:
///     return orElse();
/// }
/// ```

@optionalTypeArgs TResult maybeWhen<TResult extends Object?>({TResult Function( String payer,  BigInt block)?  shield,TResult Function( String entryRef,  String fromUa,  BigInt sendCounter,  int leg,  int taxClass)?  transfer,TResult Function( String nullifier,  int kind,  int taxClass)?  pool,TResult Function( String nullifier,  int depositIndex,  String label)?  ragequit,TResult Function( String word,  bool both)?  unresolved,TResult Function()?  unopened,required TResult orElse(),}) {final _that = this;
switch (_that) {
case ZetherReceivedFrom_Shield() when shield != null:
return shield(_that.payer,_that.block);case ZetherReceivedFrom_Transfer() when transfer != null:
return transfer(_that.entryRef,_that.fromUa,_that.sendCounter,_that.leg,_that.taxClass);case ZetherReceivedFrom_Pool() when pool != null:
return pool(_that.nullifier,_that.kind,_that.taxClass);case ZetherReceivedFrom_Ragequit() when ragequit != null:
return ragequit(_that.nullifier,_that.depositIndex,_that.label);case ZetherReceivedFrom_Unresolved() when unresolved != null:
return unresolved(_that.word,_that.both);case ZetherReceivedFrom_Unopened() when unopened != null:
return unopened();case _:
  return orElse();

}
}
/// A `switch`-like method, using callbacks.
///
/// As opposed to `map`, this offers destructuring.
/// It is equivalent to doing:
/// ```dart
/// switch (sealedClass) {
///   case Subclass(:final field):
///     return ...;
///   case Subclass2(:final field2):
///     return ...;
/// }
/// ```

@optionalTypeArgs TResult when<TResult extends Object?>({required TResult Function( String payer,  BigInt block)  shield,required TResult Function( String entryRef,  String fromUa,  BigInt sendCounter,  int leg,  int taxClass)  transfer,required TResult Function( String nullifier,  int kind,  int taxClass)  pool,required TResult Function( String nullifier,  int depositIndex,  String label)  ragequit,required TResult Function( String word,  bool both)  unresolved,required TResult Function()  unopened,}) {final _that = this;
switch (_that) {
case ZetherReceivedFrom_Shield():
return shield(_that.payer,_that.block);case ZetherReceivedFrom_Transfer():
return transfer(_that.entryRef,_that.fromUa,_that.sendCounter,_that.leg,_that.taxClass);case ZetherReceivedFrom_Pool():
return pool(_that.nullifier,_that.kind,_that.taxClass);case ZetherReceivedFrom_Ragequit():
return ragequit(_that.nullifier,_that.depositIndex,_that.label);case ZetherReceivedFrom_Unresolved():
return unresolved(_that.word,_that.both);case ZetherReceivedFrom_Unopened():
return unopened();}
}
/// A variant of `when` that fallback to returning `null`
///
/// It is equivalent to doing:
/// ```dart
/// switch (sealedClass) {
///   case Subclass(:final field):
///     return ...;
///   case _:
///     return null;
/// }
/// ```

@optionalTypeArgs TResult? whenOrNull<TResult extends Object?>({TResult? Function( String payer,  BigInt block)?  shield,TResult? Function( String entryRef,  String fromUa,  BigInt sendCounter,  int leg,  int taxClass)?  transfer,TResult? Function( String nullifier,  int kind,  int taxClass)?  pool,TResult? Function( String nullifier,  int depositIndex,  String label)?  ragequit,TResult? Function( String word,  bool both)?  unresolved,TResult? Function()?  unopened,}) {final _that = this;
switch (_that) {
case ZetherReceivedFrom_Shield() when shield != null:
return shield(_that.payer,_that.block);case ZetherReceivedFrom_Transfer() when transfer != null:
return transfer(_that.entryRef,_that.fromUa,_that.sendCounter,_that.leg,_that.taxClass);case ZetherReceivedFrom_Pool() when pool != null:
return pool(_that.nullifier,_that.kind,_that.taxClass);case ZetherReceivedFrom_Ragequit() when ragequit != null:
return ragequit(_that.nullifier,_that.depositIndex,_that.label);case ZetherReceivedFrom_Unresolved() when unresolved != null:
return unresolved(_that.word,_that.both);case ZetherReceivedFrom_Unopened() when unopened != null:
return unopened();case _:
  return null;

}
}

}

/// @nodoc


class ZetherReceivedFrom_Shield extends ZetherReceivedFrom {
  const ZetherReceivedFrom_Shield({required this.payer, required this.block}): super._();
  

 final  String payer;
 final  BigInt block;

/// Create a copy of ZetherReceivedFrom
/// with the given fields replaced by the non-null parameter values.
@JsonKey(includeFromJson: false, includeToJson: false)
@pragma('vm:prefer-inline')
$ZetherReceivedFrom_ShieldCopyWith<ZetherReceivedFrom_Shield> get copyWith => _$ZetherReceivedFrom_ShieldCopyWithImpl<ZetherReceivedFrom_Shield>(this, _$identity);



@override
bool operator ==(Object other) {
    return identical(this, other) || (other.runtimeType == runtimeType&&other is ZetherReceivedFrom_Shield&&(identical(other.payer, payer) || other.payer == payer)&&(identical(other.block, block) || other.block == block));
}


@override
int get hashCode {
    return Object.hash(runtimeType,payer,block);
}

@override
String toString() {
    return 'ZetherReceivedFrom.shield(payer: $payer, block: $block)';
}


}

/// @nodoc
abstract mixin class $ZetherReceivedFrom_ShieldCopyWith<$Res> implements $ZetherReceivedFromCopyWith<$Res> {
  factory $ZetherReceivedFrom_ShieldCopyWith(ZetherReceivedFrom_Shield value, $Res Function(ZetherReceivedFrom_Shield) _then) = _$ZetherReceivedFrom_ShieldCopyWithImpl;
@useResult
$Res call({
 String payer, BigInt block
});




}
/// @nodoc
class _$ZetherReceivedFrom_ShieldCopyWithImpl<$Res>
    implements $ZetherReceivedFrom_ShieldCopyWith<$Res> {
  _$ZetherReceivedFrom_ShieldCopyWithImpl(this._self, this._then);

  final ZetherReceivedFrom_Shield _self;
  final $Res Function(ZetherReceivedFrom_Shield) _then;

/// Create a copy of ZetherReceivedFrom
/// with the given fields replaced by the non-null parameter values.
@pragma('vm:prefer-inline') $Res call({Object? payer = null,Object? block = null,}) {
  return _then(ZetherReceivedFrom_Shield(
payer: null == payer ? _self.payer : payer // ignore: cast_nullable_to_non_nullable
as String,block: null == block ? _self.block : block // ignore: cast_nullable_to_non_nullable
as BigInt,
  ));
}


}

/// @nodoc


class ZetherReceivedFrom_Transfer extends ZetherReceivedFrom {
  const ZetherReceivedFrom_Transfer({required this.entryRef, required this.fromUa, required this.sendCounter, required this.leg, required this.taxClass}): super._();
  

 final  String entryRef;
 final  String fromUa;
 final  BigInt sendCounter;
 final  int leg;
 final  int taxClass;

/// Create a copy of ZetherReceivedFrom
/// with the given fields replaced by the non-null parameter values.
@JsonKey(includeFromJson: false, includeToJson: false)
@pragma('vm:prefer-inline')
$ZetherReceivedFrom_TransferCopyWith<ZetherReceivedFrom_Transfer> get copyWith => _$ZetherReceivedFrom_TransferCopyWithImpl<ZetherReceivedFrom_Transfer>(this, _$identity);



@override
bool operator ==(Object other) {
    return identical(this, other) || (other.runtimeType == runtimeType&&other is ZetherReceivedFrom_Transfer&&(identical(other.entryRef, entryRef) || other.entryRef == entryRef)&&(identical(other.fromUa, fromUa) || other.fromUa == fromUa)&&(identical(other.sendCounter, sendCounter) || other.sendCounter == sendCounter)&&(identical(other.leg, leg) || other.leg == leg)&&(identical(other.taxClass, taxClass) || other.taxClass == taxClass));
}


@override
int get hashCode {
    return Object.hash(runtimeType,entryRef,fromUa,sendCounter,leg,taxClass);
}

@override
String toString() {
    return 'ZetherReceivedFrom.transfer(entryRef: $entryRef, fromUa: $fromUa, sendCounter: $sendCounter, leg: $leg, taxClass: $taxClass)';
}


}

/// @nodoc
abstract mixin class $ZetherReceivedFrom_TransferCopyWith<$Res> implements $ZetherReceivedFromCopyWith<$Res> {
  factory $ZetherReceivedFrom_TransferCopyWith(ZetherReceivedFrom_Transfer value, $Res Function(ZetherReceivedFrom_Transfer) _then) = _$ZetherReceivedFrom_TransferCopyWithImpl;
@useResult
$Res call({
 String entryRef, String fromUa, BigInt sendCounter, int leg, int taxClass
});




}
/// @nodoc
class _$ZetherReceivedFrom_TransferCopyWithImpl<$Res>
    implements $ZetherReceivedFrom_TransferCopyWith<$Res> {
  _$ZetherReceivedFrom_TransferCopyWithImpl(this._self, this._then);

  final ZetherReceivedFrom_Transfer _self;
  final $Res Function(ZetherReceivedFrom_Transfer) _then;

/// Create a copy of ZetherReceivedFrom
/// with the given fields replaced by the non-null parameter values.
@pragma('vm:prefer-inline') $Res call({Object? entryRef = null,Object? fromUa = null,Object? sendCounter = null,Object? leg = null,Object? taxClass = null,}) {
  return _then(ZetherReceivedFrom_Transfer(
entryRef: null == entryRef ? _self.entryRef : entryRef // ignore: cast_nullable_to_non_nullable
as String,fromUa: null == fromUa ? _self.fromUa : fromUa // ignore: cast_nullable_to_non_nullable
as String,sendCounter: null == sendCounter ? _self.sendCounter : sendCounter // ignore: cast_nullable_to_non_nullable
as BigInt,leg: null == leg ? _self.leg : leg // ignore: cast_nullable_to_non_nullable
as int,taxClass: null == taxClass ? _self.taxClass : taxClass // ignore: cast_nullable_to_non_nullable
as int,
  ));
}


}

/// @nodoc


class ZetherReceivedFrom_Pool extends ZetherReceivedFrom {
  const ZetherReceivedFrom_Pool({required this.nullifier, required this.kind, required this.taxClass}): super._();
  

 final  String nullifier;
 final  int kind;
 final  int taxClass;

/// Create a copy of ZetherReceivedFrom
/// with the given fields replaced by the non-null parameter values.
@JsonKey(includeFromJson: false, includeToJson: false)
@pragma('vm:prefer-inline')
$ZetherReceivedFrom_PoolCopyWith<ZetherReceivedFrom_Pool> get copyWith => _$ZetherReceivedFrom_PoolCopyWithImpl<ZetherReceivedFrom_Pool>(this, _$identity);



@override
bool operator ==(Object other) {
    return identical(this, other) || (other.runtimeType == runtimeType&&other is ZetherReceivedFrom_Pool&&(identical(other.nullifier, nullifier) || other.nullifier == nullifier)&&(identical(other.kind, kind) || other.kind == kind)&&(identical(other.taxClass, taxClass) || other.taxClass == taxClass));
}


@override
int get hashCode {
    return Object.hash(runtimeType,nullifier,kind,taxClass);
}

@override
String toString() {
    return 'ZetherReceivedFrom.pool(nullifier: $nullifier, kind: $kind, taxClass: $taxClass)';
}


}

/// @nodoc
abstract mixin class $ZetherReceivedFrom_PoolCopyWith<$Res> implements $ZetherReceivedFromCopyWith<$Res> {
  factory $ZetherReceivedFrom_PoolCopyWith(ZetherReceivedFrom_Pool value, $Res Function(ZetherReceivedFrom_Pool) _then) = _$ZetherReceivedFrom_PoolCopyWithImpl;
@useResult
$Res call({
 String nullifier, int kind, int taxClass
});




}
/// @nodoc
class _$ZetherReceivedFrom_PoolCopyWithImpl<$Res>
    implements $ZetherReceivedFrom_PoolCopyWith<$Res> {
  _$ZetherReceivedFrom_PoolCopyWithImpl(this._self, this._then);

  final ZetherReceivedFrom_Pool _self;
  final $Res Function(ZetherReceivedFrom_Pool) _then;

/// Create a copy of ZetherReceivedFrom
/// with the given fields replaced by the non-null parameter values.
@pragma('vm:prefer-inline') $Res call({Object? nullifier = null,Object? kind = null,Object? taxClass = null,}) {
  return _then(ZetherReceivedFrom_Pool(
nullifier: null == nullifier ? _self.nullifier : nullifier // ignore: cast_nullable_to_non_nullable
as String,kind: null == kind ? _self.kind : kind // ignore: cast_nullable_to_non_nullable
as int,taxClass: null == taxClass ? _self.taxClass : taxClass // ignore: cast_nullable_to_non_nullable
as int,
  ));
}


}

/// @nodoc


class ZetherReceivedFrom_Ragequit extends ZetherReceivedFrom {
  const ZetherReceivedFrom_Ragequit({required this.nullifier, required this.depositIndex, required this.label}): super._();
  

 final  String nullifier;
 final  int depositIndex;
 final  String label;

/// Create a copy of ZetherReceivedFrom
/// with the given fields replaced by the non-null parameter values.
@JsonKey(includeFromJson: false, includeToJson: false)
@pragma('vm:prefer-inline')
$ZetherReceivedFrom_RagequitCopyWith<ZetherReceivedFrom_Ragequit> get copyWith => _$ZetherReceivedFrom_RagequitCopyWithImpl<ZetherReceivedFrom_Ragequit>(this, _$identity);



@override
bool operator ==(Object other) {
    return identical(this, other) || (other.runtimeType == runtimeType&&other is ZetherReceivedFrom_Ragequit&&(identical(other.nullifier, nullifier) || other.nullifier == nullifier)&&(identical(other.depositIndex, depositIndex) || other.depositIndex == depositIndex)&&(identical(other.label, label) || other.label == label));
}


@override
int get hashCode {
    return Object.hash(runtimeType,nullifier,depositIndex,label);
}

@override
String toString() {
    return 'ZetherReceivedFrom.ragequit(nullifier: $nullifier, depositIndex: $depositIndex, label: $label)';
}


}

/// @nodoc
abstract mixin class $ZetherReceivedFrom_RagequitCopyWith<$Res> implements $ZetherReceivedFromCopyWith<$Res> {
  factory $ZetherReceivedFrom_RagequitCopyWith(ZetherReceivedFrom_Ragequit value, $Res Function(ZetherReceivedFrom_Ragequit) _then) = _$ZetherReceivedFrom_RagequitCopyWithImpl;
@useResult
$Res call({
 String nullifier, int depositIndex, String label
});




}
/// @nodoc
class _$ZetherReceivedFrom_RagequitCopyWithImpl<$Res>
    implements $ZetherReceivedFrom_RagequitCopyWith<$Res> {
  _$ZetherReceivedFrom_RagequitCopyWithImpl(this._self, this._then);

  final ZetherReceivedFrom_Ragequit _self;
  final $Res Function(ZetherReceivedFrom_Ragequit) _then;

/// Create a copy of ZetherReceivedFrom
/// with the given fields replaced by the non-null parameter values.
@pragma('vm:prefer-inline') $Res call({Object? nullifier = null,Object? depositIndex = null,Object? label = null,}) {
  return _then(ZetherReceivedFrom_Ragequit(
nullifier: null == nullifier ? _self.nullifier : nullifier // ignore: cast_nullable_to_non_nullable
as String,depositIndex: null == depositIndex ? _self.depositIndex : depositIndex // ignore: cast_nullable_to_non_nullable
as int,label: null == label ? _self.label : label // ignore: cast_nullable_to_non_nullable
as String,
  ));
}


}

/// @nodoc


class ZetherReceivedFrom_Unresolved extends ZetherReceivedFrom {
  const ZetherReceivedFrom_Unresolved({required this.word, required this.both}): super._();
  

 final  String word;
 final  bool both;

/// Create a copy of ZetherReceivedFrom
/// with the given fields replaced by the non-null parameter values.
@JsonKey(includeFromJson: false, includeToJson: false)
@pragma('vm:prefer-inline')
$ZetherReceivedFrom_UnresolvedCopyWith<ZetherReceivedFrom_Unresolved> get copyWith => _$ZetherReceivedFrom_UnresolvedCopyWithImpl<ZetherReceivedFrom_Unresolved>(this, _$identity);



@override
bool operator ==(Object other) {
    return identical(this, other) || (other.runtimeType == runtimeType&&other is ZetherReceivedFrom_Unresolved&&(identical(other.word, word) || other.word == word)&&(identical(other.both, both) || other.both == both));
}


@override
int get hashCode {
    return Object.hash(runtimeType,word,both);
}

@override
String toString() {
    return 'ZetherReceivedFrom.unresolved(word: $word, both: $both)';
}


}

/// @nodoc
abstract mixin class $ZetherReceivedFrom_UnresolvedCopyWith<$Res> implements $ZetherReceivedFromCopyWith<$Res> {
  factory $ZetherReceivedFrom_UnresolvedCopyWith(ZetherReceivedFrom_Unresolved value, $Res Function(ZetherReceivedFrom_Unresolved) _then) = _$ZetherReceivedFrom_UnresolvedCopyWithImpl;
@useResult
$Res call({
 String word, bool both
});




}
/// @nodoc
class _$ZetherReceivedFrom_UnresolvedCopyWithImpl<$Res>
    implements $ZetherReceivedFrom_UnresolvedCopyWith<$Res> {
  _$ZetherReceivedFrom_UnresolvedCopyWithImpl(this._self, this._then);

  final ZetherReceivedFrom_Unresolved _self;
  final $Res Function(ZetherReceivedFrom_Unresolved) _then;

/// Create a copy of ZetherReceivedFrom
/// with the given fields replaced by the non-null parameter values.
@pragma('vm:prefer-inline') $Res call({Object? word = null,Object? both = null,}) {
  return _then(ZetherReceivedFrom_Unresolved(
word: null == word ? _self.word : word // ignore: cast_nullable_to_non_nullable
as String,both: null == both ? _self.both : both // ignore: cast_nullable_to_non_nullable
as bool,
  ));
}


}

/// @nodoc


class ZetherReceivedFrom_Unopened extends ZetherReceivedFrom {
  const ZetherReceivedFrom_Unopened(): super._();
  






@override
bool operator ==(Object other) {
    return identical(this, other) || (other.runtimeType == runtimeType&&other is ZetherReceivedFrom_Unopened);
}


@override
int get hashCode => runtimeType.hashCode;

@override
String toString() {
    return 'ZetherReceivedFrom.unopened()';
}


}




/// @nodoc
mixin _$ZetherTaxPay {





@override
bool operator ==(Object other) {
    return identical(this, other) || (other.runtimeType == runtimeType&&other is ZetherTaxPay);
}


@override
int get hashCode => runtimeType.hashCode;

@override
String toString() {
    return 'ZetherTaxPay()';
}


}

/// @nodoc
class $ZetherTaxPayCopyWith<$Res>  {
$ZetherTaxPayCopyWith(ZetherTaxPay _, $Res Function(ZetherTaxPay) __);
}


/// Adds pattern-matching-related methods to [ZetherTaxPay].
extension ZetherTaxPayPatterns on ZetherTaxPay {
/// A variant of `map` that fallback to returning `orElse`.
///
/// It is equivalent to doing:
/// ```dart
/// switch (sealedClass) {
///   case final Subclass value:
///     return ...;
///   case _:
///     return orElse();
/// }
/// ```

@optionalTypeArgs TResult maybeMap<TResult extends Object?>({TResult Function( ZetherTaxPay_Amounts value)?  amounts,TResult Function( ZetherTaxPay_Invoice value)?  invoice,required TResult orElse(),}){
final _that = this;
switch (_that) {
case ZetherTaxPay_Amounts() when amounts != null:
return amounts(_that);case ZetherTaxPay_Invoice() when invoice != null:
return invoice(_that);case _:
  return orElse();

}
}
/// A `switch`-like method, using callbacks.
///
/// Callbacks receives the raw object, upcasted.
/// It is equivalent to doing:
/// ```dart
/// switch (sealedClass) {
///   case final Subclass value:
///     return ...;
///   case final Subclass2 value:
///     return ...;
/// }
/// ```

@optionalTypeArgs TResult map<TResult extends Object?>({required TResult Function( ZetherTaxPay_Amounts value)  amounts,required TResult Function( ZetherTaxPay_Invoice value)  invoice,}){
final _that = this;
switch (_that) {
case ZetherTaxPay_Amounts():
return amounts(_that);case ZetherTaxPay_Invoice():
return invoice(_that);}
}
/// A variant of `map` that fallback to returning `null`.
///
/// It is equivalent to doing:
/// ```dart
/// switch (sealedClass) {
///   case final Subclass value:
///     return ...;
///   case _:
///     return null;
/// }
/// ```

@optionalTypeArgs TResult? mapOrNull<TResult extends Object?>({TResult? Function( ZetherTaxPay_Amounts value)?  amounts,TResult? Function( ZetherTaxPay_Invoice value)?  invoice,}){
final _that = this;
switch (_that) {
case ZetherTaxPay_Amounts() when amounts != null:
return amounts(_that);case ZetherTaxPay_Invoice() when invoice != null:
return invoice(_that);case _:
  return null;

}
}
/// A variant of `when` that fallback to an `orElse` callback.
///
/// It is equivalent to doing:
/// ```dart
/// switch (sealedClass) {
///   case Subclass(:final field):
///     return ...;
///   case _:
///     return orElse();
/// }
/// ```

@optionalTypeArgs TResult maybeWhen<TResult extends Object?>({TResult Function( String payee,  String net,  String tax,  int class_)?  amounts,TResult Function( IssuedInvoice invoice,  InvoiceChoice choice)?  invoice,required TResult orElse(),}) {final _that = this;
switch (_that) {
case ZetherTaxPay_Amounts() when amounts != null:
return amounts(_that.payee,_that.net,_that.tax,_that.class_);case ZetherTaxPay_Invoice() when invoice != null:
return invoice(_that.invoice,_that.choice);case _:
  return orElse();

}
}
/// A `switch`-like method, using callbacks.
///
/// As opposed to `map`, this offers destructuring.
/// It is equivalent to doing:
/// ```dart
/// switch (sealedClass) {
///   case Subclass(:final field):
///     return ...;
///   case Subclass2(:final field2):
///     return ...;
/// }
/// ```

@optionalTypeArgs TResult when<TResult extends Object?>({required TResult Function( String payee,  String net,  String tax,  int class_)  amounts,required TResult Function( IssuedInvoice invoice,  InvoiceChoice choice)  invoice,}) {final _that = this;
switch (_that) {
case ZetherTaxPay_Amounts():
return amounts(_that.payee,_that.net,_that.tax,_that.class_);case ZetherTaxPay_Invoice():
return invoice(_that.invoice,_that.choice);}
}
/// A variant of `when` that fallback to returning `null`
///
/// It is equivalent to doing:
/// ```dart
/// switch (sealedClass) {
///   case Subclass(:final field):
///     return ...;
///   case _:
///     return null;
/// }
/// ```

@optionalTypeArgs TResult? whenOrNull<TResult extends Object?>({TResult? Function( String payee,  String net,  String tax,  int class_)?  amounts,TResult? Function( IssuedInvoice invoice,  InvoiceChoice choice)?  invoice,}) {final _that = this;
switch (_that) {
case ZetherTaxPay_Amounts() when amounts != null:
return amounts(_that.payee,_that.net,_that.tax,_that.class_);case ZetherTaxPay_Invoice() when invoice != null:
return invoice(_that.invoice,_that.choice);case _:
  return null;

}
}

}

/// @nodoc


class ZetherTaxPay_Amounts extends ZetherTaxPay {
  const ZetherTaxPay_Amounts({required this.payee, required this.net, required this.tax, required this.class_}): super._();
  

 final  String payee;
 final  String net;
 final  String tax;
 final  int class_;

/// Create a copy of ZetherTaxPay
/// with the given fields replaced by the non-null parameter values.
@JsonKey(includeFromJson: false, includeToJson: false)
@pragma('vm:prefer-inline')
$ZetherTaxPay_AmountsCopyWith<ZetherTaxPay_Amounts> get copyWith => _$ZetherTaxPay_AmountsCopyWithImpl<ZetherTaxPay_Amounts>(this, _$identity);



@override
bool operator ==(Object other) {
    return identical(this, other) || (other.runtimeType == runtimeType&&other is ZetherTaxPay_Amounts&&(identical(other.payee, payee) || other.payee == payee)&&(identical(other.net, net) || other.net == net)&&(identical(other.tax, tax) || other.tax == tax)&&(identical(other.class_, class_) || other.class_ == class_));
}


@override
int get hashCode {
    return Object.hash(runtimeType,payee,net,tax,class_);
}

@override
String toString() {
    return 'ZetherTaxPay.amounts(payee: $payee, net: $net, tax: $tax, class_: $class_)';
}


}

/// @nodoc
abstract mixin class $ZetherTaxPay_AmountsCopyWith<$Res> implements $ZetherTaxPayCopyWith<$Res> {
  factory $ZetherTaxPay_AmountsCopyWith(ZetherTaxPay_Amounts value, $Res Function(ZetherTaxPay_Amounts) _then) = _$ZetherTaxPay_AmountsCopyWithImpl;
@useResult
$Res call({
 String payee, String net, String tax, int class_
});




}
/// @nodoc
class _$ZetherTaxPay_AmountsCopyWithImpl<$Res>
    implements $ZetherTaxPay_AmountsCopyWith<$Res> {
  _$ZetherTaxPay_AmountsCopyWithImpl(this._self, this._then);

  final ZetherTaxPay_Amounts _self;
  final $Res Function(ZetherTaxPay_Amounts) _then;

/// Create a copy of ZetherTaxPay
/// with the given fields replaced by the non-null parameter values.
@pragma('vm:prefer-inline') $Res call({Object? payee = null,Object? net = null,Object? tax = null,Object? class_ = null,}) {
  return _then(ZetherTaxPay_Amounts(
payee: null == payee ? _self.payee : payee // ignore: cast_nullable_to_non_nullable
as String,net: null == net ? _self.net : net // ignore: cast_nullable_to_non_nullable
as String,tax: null == tax ? _self.tax : tax // ignore: cast_nullable_to_non_nullable
as String,class_: null == class_ ? _self.class_ : class_ // ignore: cast_nullable_to_non_nullable
as int,
  ));
}


}

/// @nodoc


class ZetherTaxPay_Invoice extends ZetherTaxPay {
  const ZetherTaxPay_Invoice({required this.invoice, required this.choice}): super._();
  

 final  IssuedInvoice invoice;
 final  InvoiceChoice choice;

/// Create a copy of ZetherTaxPay
/// with the given fields replaced by the non-null parameter values.
@JsonKey(includeFromJson: false, includeToJson: false)
@pragma('vm:prefer-inline')
$ZetherTaxPay_InvoiceCopyWith<ZetherTaxPay_Invoice> get copyWith => _$ZetherTaxPay_InvoiceCopyWithImpl<ZetherTaxPay_Invoice>(this, _$identity);



@override
bool operator ==(Object other) {
    return identical(this, other) || (other.runtimeType == runtimeType&&other is ZetherTaxPay_Invoice&&(identical(other.invoice, invoice) || other.invoice == invoice)&&(identical(other.choice, choice) || other.choice == choice));
}


@override
int get hashCode {
    return Object.hash(runtimeType,invoice,choice);
}

@override
String toString() {
    return 'ZetherTaxPay.invoice(invoice: $invoice, choice: $choice)';
}


}

/// @nodoc
abstract mixin class $ZetherTaxPay_InvoiceCopyWith<$Res> implements $ZetherTaxPayCopyWith<$Res> {
  factory $ZetherTaxPay_InvoiceCopyWith(ZetherTaxPay_Invoice value, $Res Function(ZetherTaxPay_Invoice) _then) = _$ZetherTaxPay_InvoiceCopyWithImpl;
@useResult
$Res call({
 IssuedInvoice invoice, InvoiceChoice choice
});




}
/// @nodoc
class _$ZetherTaxPay_InvoiceCopyWithImpl<$Res>
    implements $ZetherTaxPay_InvoiceCopyWith<$Res> {
  _$ZetherTaxPay_InvoiceCopyWithImpl(this._self, this._then);

  final ZetherTaxPay_Invoice _self;
  final $Res Function(ZetherTaxPay_Invoice) _then;

/// Create a copy of ZetherTaxPay
/// with the given fields replaced by the non-null parameter values.
@pragma('vm:prefer-inline') $Res call({Object? invoice = null,Object? choice = null,}) {
  return _then(ZetherTaxPay_Invoice(
invoice: null == invoice ? _self.invoice : invoice // ignore: cast_nullable_to_non_nullable
as IssuedInvoice,choice: null == choice ? _self.choice : choice // ignore: cast_nullable_to_non_nullable
as InvoiceChoice,
  ));
}


}

// dart format on
