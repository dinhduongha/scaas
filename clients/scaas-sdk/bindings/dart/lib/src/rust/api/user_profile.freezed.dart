// GENERATED CODE - DO NOT MODIFY BY HAND
// coverage:ignore-file
// ignore_for_file: type=lint, type=warning, deprecated_member_use, deprecated_member_use_from_same_package
// ignore_for_file: unused_element, deprecated_member_use, deprecated_member_use_from_same_package, use_function_type_syntax_for_parameters, unnecessary_const, avoid_init_to_null, invalid_override_different_default_values_named, prefer_expression_function_bodies, annotate_overrides, invalid_annotation_target, unnecessary_question_mark

part of 'user_profile.dart';

// **************************************************************************
// FreezedGenerator
// **************************************************************************

// GENERATED CODE - DO NOT MODIFY BY HAND
// dart format off
T _$identity<T>(T value) => value;
/// @nodoc
mixin _$Setting {





@override
bool operator ==(Object other) {
    return identical(this, other) || (other.runtimeType == runtimeType&&other is Setting);
}


@override
int get hashCode => runtimeType.hashCode;

@override
String toString() {
    return 'Setting()';
}


}

/// @nodoc
class $SettingCopyWith<$Res>  {
$SettingCopyWith(Setting _, $Res Function(Setting) __);
}


/// Adds pattern-matching-related methods to [Setting].
extension SettingPatterns on Setting {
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

@optionalTypeArgs TResult maybeMap<TResult extends Object?>({TResult Function( Setting_Caps value)?  caps,TResult Function( Setting_DefaultChain value)?  defaultChain,TResult Function( Setting_StrictMajority value)?  strictMajority,TResult Function( Setting_Endpoint value)?  endpoint,TResult Function( Setting_First value)?  first,TResult Function( Setting_IdleLock value)?  idleLock,TResult Function( Setting_Clipboard value)?  clipboard,required TResult orElse(),}){
final _that = this;
switch (_that) {
case Setting_Caps() when caps != null:
return caps(_that);case Setting_DefaultChain() when defaultChain != null:
return defaultChain(_that);case Setting_StrictMajority() when strictMajority != null:
return strictMajority(_that);case Setting_Endpoint() when endpoint != null:
return endpoint(_that);case Setting_First() when first != null:
return first(_that);case Setting_IdleLock() when idleLock != null:
return idleLock(_that);case Setting_Clipboard() when clipboard != null:
return clipboard(_that);case _:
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

@optionalTypeArgs TResult map<TResult extends Object?>({required TResult Function( Setting_Caps value)  caps,required TResult Function( Setting_DefaultChain value)  defaultChain,required TResult Function( Setting_StrictMajority value)  strictMajority,required TResult Function( Setting_Endpoint value)  endpoint,required TResult Function( Setting_First value)  first,required TResult Function( Setting_IdleLock value)  idleLock,required TResult Function( Setting_Clipboard value)  clipboard,}){
final _that = this;
switch (_that) {
case Setting_Caps():
return caps(_that);case Setting_DefaultChain():
return defaultChain(_that);case Setting_StrictMajority():
return strictMajority(_that);case Setting_Endpoint():
return endpoint(_that);case Setting_First():
return first(_that);case Setting_IdleLock():
return idleLock(_that);case Setting_Clipboard():
return clipboard(_that);}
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

@optionalTypeArgs TResult? mapOrNull<TResult extends Object?>({TResult? Function( Setting_Caps value)?  caps,TResult? Function( Setting_DefaultChain value)?  defaultChain,TResult? Function( Setting_StrictMajority value)?  strictMajority,TResult? Function( Setting_Endpoint value)?  endpoint,TResult? Function( Setting_First value)?  first,TResult? Function( Setting_IdleLock value)?  idleLock,TResult? Function( Setting_Clipboard value)?  clipboard,}){
final _that = this;
switch (_that) {
case Setting_Caps() when caps != null:
return caps(_that);case Setting_DefaultChain() when defaultChain != null:
return defaultChain(_that);case Setting_StrictMajority() when strictMajority != null:
return strictMajority(_that);case Setting_Endpoint() when endpoint != null:
return endpoint(_that);case Setting_First() when first != null:
return first(_that);case Setting_IdleLock() when idleLock != null:
return idleLock(_that);case Setting_Clipboard() when clipboard != null:
return clipboard(_that);case _:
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

@optionalTypeArgs TResult maybeWhen<TResult extends Object?>({TResult Function( String? chain,  Caps caps)?  caps,TResult Function( String field0)?  defaultChain,TResult Function( String field0)?  strictMajority,TResult Function( String chain,  EndpointList list,  String label,  String? host)?  endpoint,TResult Function( String chain,  EndpointList list,  String label)?  first,TResult Function( BigInt field0)?  idleLock,TResult Function()?  clipboard,required TResult orElse(),}) {final _that = this;
switch (_that) {
case Setting_Caps() when caps != null:
return caps(_that.chain,_that.caps);case Setting_DefaultChain() when defaultChain != null:
return defaultChain(_that.field0);case Setting_StrictMajority() when strictMajority != null:
return strictMajority(_that.field0);case Setting_Endpoint() when endpoint != null:
return endpoint(_that.chain,_that.list,_that.label,_that.host);case Setting_First() when first != null:
return first(_that.chain,_that.list,_that.label);case Setting_IdleLock() when idleLock != null:
return idleLock(_that.field0);case Setting_Clipboard() when clipboard != null:
return clipboard();case _:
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

@optionalTypeArgs TResult when<TResult extends Object?>({required TResult Function( String? chain,  Caps caps)  caps,required TResult Function( String field0)  defaultChain,required TResult Function( String field0)  strictMajority,required TResult Function( String chain,  EndpointList list,  String label,  String? host)  endpoint,required TResult Function( String chain,  EndpointList list,  String label)  first,required TResult Function( BigInt field0)  idleLock,required TResult Function()  clipboard,}) {final _that = this;
switch (_that) {
case Setting_Caps():
return caps(_that.chain,_that.caps);case Setting_DefaultChain():
return defaultChain(_that.field0);case Setting_StrictMajority():
return strictMajority(_that.field0);case Setting_Endpoint():
return endpoint(_that.chain,_that.list,_that.label,_that.host);case Setting_First():
return first(_that.chain,_that.list,_that.label);case Setting_IdleLock():
return idleLock(_that.field0);case Setting_Clipboard():
return clipboard();}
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

@optionalTypeArgs TResult? whenOrNull<TResult extends Object?>({TResult? Function( String? chain,  Caps caps)?  caps,TResult? Function( String field0)?  defaultChain,TResult? Function( String field0)?  strictMajority,TResult? Function( String chain,  EndpointList list,  String label,  String? host)?  endpoint,TResult? Function( String chain,  EndpointList list,  String label)?  first,TResult? Function( BigInt field0)?  idleLock,TResult? Function()?  clipboard,}) {final _that = this;
switch (_that) {
case Setting_Caps() when caps != null:
return caps(_that.chain,_that.caps);case Setting_DefaultChain() when defaultChain != null:
return defaultChain(_that.field0);case Setting_StrictMajority() when strictMajority != null:
return strictMajority(_that.field0);case Setting_Endpoint() when endpoint != null:
return endpoint(_that.chain,_that.list,_that.label,_that.host);case Setting_First() when first != null:
return first(_that.chain,_that.list,_that.label);case Setting_IdleLock() when idleLock != null:
return idleLock(_that.field0);case Setting_Clipboard() when clipboard != null:
return clipboard();case _:
  return null;

}
}

}

/// @nodoc


class Setting_Caps extends Setting {
  const Setting_Caps({this.chain, required this.caps}): super._();
  

 final  String? chain;
 final  Caps caps;

/// Create a copy of Setting
/// with the given fields replaced by the non-null parameter values.
@JsonKey(includeFromJson: false, includeToJson: false)
@pragma('vm:prefer-inline')
$Setting_CapsCopyWith<Setting_Caps> get copyWith => _$Setting_CapsCopyWithImpl<Setting_Caps>(this, _$identity);



@override
bool operator ==(Object other) {
    return identical(this, other) || (other.runtimeType == runtimeType&&other is Setting_Caps&&(identical(other.chain, chain) || other.chain == chain)&&(identical(other.caps, caps) || other.caps == caps));
}


@override
int get hashCode {
    return Object.hash(runtimeType,chain,caps);
}

@override
String toString() {
    return 'Setting.caps(chain: $chain, caps: $caps)';
}


}

/// @nodoc
abstract mixin class $Setting_CapsCopyWith<$Res> implements $SettingCopyWith<$Res> {
  factory $Setting_CapsCopyWith(Setting_Caps value, $Res Function(Setting_Caps) _then) = _$Setting_CapsCopyWithImpl;
@useResult
$Res call({
 String? chain, Caps caps
});




}
/// @nodoc
class _$Setting_CapsCopyWithImpl<$Res>
    implements $Setting_CapsCopyWith<$Res> {
  _$Setting_CapsCopyWithImpl(this._self, this._then);

  final Setting_Caps _self;
  final $Res Function(Setting_Caps) _then;

/// Create a copy of Setting
/// with the given fields replaced by the non-null parameter values.
@pragma('vm:prefer-inline') $Res call({Object? chain = freezed,Object? caps = null,}) {
  return _then(Setting_Caps(
chain: freezed == chain ? _self.chain : chain // ignore: cast_nullable_to_non_nullable
as String?,caps: null == caps ? _self.caps : caps // ignore: cast_nullable_to_non_nullable
as Caps,
  ));
}


}

/// @nodoc


class Setting_DefaultChain extends Setting {
  const Setting_DefaultChain(this.field0): super._();
  

 final  String field0;

/// Create a copy of Setting
/// with the given fields replaced by the non-null parameter values.
@JsonKey(includeFromJson: false, includeToJson: false)
@pragma('vm:prefer-inline')
$Setting_DefaultChainCopyWith<Setting_DefaultChain> get copyWith => _$Setting_DefaultChainCopyWithImpl<Setting_DefaultChain>(this, _$identity);



@override
bool operator ==(Object other) {
    return identical(this, other) || (other.runtimeType == runtimeType&&other is Setting_DefaultChain&&(identical(other.field0, field0) || other.field0 == field0));
}


@override
int get hashCode {
    return Object.hash(runtimeType,field0);
}

@override
String toString() {
    return 'Setting.defaultChain(field0: $field0)';
}


}

/// @nodoc
abstract mixin class $Setting_DefaultChainCopyWith<$Res> implements $SettingCopyWith<$Res> {
  factory $Setting_DefaultChainCopyWith(Setting_DefaultChain value, $Res Function(Setting_DefaultChain) _then) = _$Setting_DefaultChainCopyWithImpl;
@useResult
$Res call({
 String field0
});




}
/// @nodoc
class _$Setting_DefaultChainCopyWithImpl<$Res>
    implements $Setting_DefaultChainCopyWith<$Res> {
  _$Setting_DefaultChainCopyWithImpl(this._self, this._then);

  final Setting_DefaultChain _self;
  final $Res Function(Setting_DefaultChain) _then;

/// Create a copy of Setting
/// with the given fields replaced by the non-null parameter values.
@pragma('vm:prefer-inline') $Res call({Object? field0 = null,}) {
  return _then(Setting_DefaultChain(
null == field0 ? _self.field0 : field0 // ignore: cast_nullable_to_non_nullable
as String,
  ));
}


}

/// @nodoc


class Setting_StrictMajority extends Setting {
  const Setting_StrictMajority(this.field0): super._();
  

 final  String field0;

/// Create a copy of Setting
/// with the given fields replaced by the non-null parameter values.
@JsonKey(includeFromJson: false, includeToJson: false)
@pragma('vm:prefer-inline')
$Setting_StrictMajorityCopyWith<Setting_StrictMajority> get copyWith => _$Setting_StrictMajorityCopyWithImpl<Setting_StrictMajority>(this, _$identity);



@override
bool operator ==(Object other) {
    return identical(this, other) || (other.runtimeType == runtimeType&&other is Setting_StrictMajority&&(identical(other.field0, field0) || other.field0 == field0));
}


@override
int get hashCode {
    return Object.hash(runtimeType,field0);
}

@override
String toString() {
    return 'Setting.strictMajority(field0: $field0)';
}


}

/// @nodoc
abstract mixin class $Setting_StrictMajorityCopyWith<$Res> implements $SettingCopyWith<$Res> {
  factory $Setting_StrictMajorityCopyWith(Setting_StrictMajority value, $Res Function(Setting_StrictMajority) _then) = _$Setting_StrictMajorityCopyWithImpl;
@useResult
$Res call({
 String field0
});




}
/// @nodoc
class _$Setting_StrictMajorityCopyWithImpl<$Res>
    implements $Setting_StrictMajorityCopyWith<$Res> {
  _$Setting_StrictMajorityCopyWithImpl(this._self, this._then);

  final Setting_StrictMajority _self;
  final $Res Function(Setting_StrictMajority) _then;

/// Create a copy of Setting
/// with the given fields replaced by the non-null parameter values.
@pragma('vm:prefer-inline') $Res call({Object? field0 = null,}) {
  return _then(Setting_StrictMajority(
null == field0 ? _self.field0 : field0 // ignore: cast_nullable_to_non_nullable
as String,
  ));
}


}

/// @nodoc


class Setting_Endpoint extends Setting {
  const Setting_Endpoint({required this.chain, required this.list, required this.label, this.host}): super._();
  

 final  String chain;
 final  EndpointList list;
 final  String label;
 final  String? host;

/// Create a copy of Setting
/// with the given fields replaced by the non-null parameter values.
@JsonKey(includeFromJson: false, includeToJson: false)
@pragma('vm:prefer-inline')
$Setting_EndpointCopyWith<Setting_Endpoint> get copyWith => _$Setting_EndpointCopyWithImpl<Setting_Endpoint>(this, _$identity);



@override
bool operator ==(Object other) {
    return identical(this, other) || (other.runtimeType == runtimeType&&other is Setting_Endpoint&&(identical(other.chain, chain) || other.chain == chain)&&(identical(other.list, list) || other.list == list)&&(identical(other.label, label) || other.label == label)&&(identical(other.host, host) || other.host == host));
}


@override
int get hashCode {
    return Object.hash(runtimeType,chain,list,label,host);
}

@override
String toString() {
    return 'Setting.endpoint(chain: $chain, list: $list, label: $label, host: $host)';
}


}

/// @nodoc
abstract mixin class $Setting_EndpointCopyWith<$Res> implements $SettingCopyWith<$Res> {
  factory $Setting_EndpointCopyWith(Setting_Endpoint value, $Res Function(Setting_Endpoint) _then) = _$Setting_EndpointCopyWithImpl;
@useResult
$Res call({
 String chain, EndpointList list, String label, String? host
});




}
/// @nodoc
class _$Setting_EndpointCopyWithImpl<$Res>
    implements $Setting_EndpointCopyWith<$Res> {
  _$Setting_EndpointCopyWithImpl(this._self, this._then);

  final Setting_Endpoint _self;
  final $Res Function(Setting_Endpoint) _then;

/// Create a copy of Setting
/// with the given fields replaced by the non-null parameter values.
@pragma('vm:prefer-inline') $Res call({Object? chain = null,Object? list = null,Object? label = null,Object? host = freezed,}) {
  return _then(Setting_Endpoint(
chain: null == chain ? _self.chain : chain // ignore: cast_nullable_to_non_nullable
as String,list: null == list ? _self.list : list // ignore: cast_nullable_to_non_nullable
as EndpointList,label: null == label ? _self.label : label // ignore: cast_nullable_to_non_nullable
as String,host: freezed == host ? _self.host : host // ignore: cast_nullable_to_non_nullable
as String?,
  ));
}


}

/// @nodoc


class Setting_First extends Setting {
  const Setting_First({required this.chain, required this.list, required this.label}): super._();
  

 final  String chain;
 final  EndpointList list;
 final  String label;

/// Create a copy of Setting
/// with the given fields replaced by the non-null parameter values.
@JsonKey(includeFromJson: false, includeToJson: false)
@pragma('vm:prefer-inline')
$Setting_FirstCopyWith<Setting_First> get copyWith => _$Setting_FirstCopyWithImpl<Setting_First>(this, _$identity);



@override
bool operator ==(Object other) {
    return identical(this, other) || (other.runtimeType == runtimeType&&other is Setting_First&&(identical(other.chain, chain) || other.chain == chain)&&(identical(other.list, list) || other.list == list)&&(identical(other.label, label) || other.label == label));
}


@override
int get hashCode {
    return Object.hash(runtimeType,chain,list,label);
}

@override
String toString() {
    return 'Setting.first(chain: $chain, list: $list, label: $label)';
}


}

/// @nodoc
abstract mixin class $Setting_FirstCopyWith<$Res> implements $SettingCopyWith<$Res> {
  factory $Setting_FirstCopyWith(Setting_First value, $Res Function(Setting_First) _then) = _$Setting_FirstCopyWithImpl;
@useResult
$Res call({
 String chain, EndpointList list, String label
});




}
/// @nodoc
class _$Setting_FirstCopyWithImpl<$Res>
    implements $Setting_FirstCopyWith<$Res> {
  _$Setting_FirstCopyWithImpl(this._self, this._then);

  final Setting_First _self;
  final $Res Function(Setting_First) _then;

/// Create a copy of Setting
/// with the given fields replaced by the non-null parameter values.
@pragma('vm:prefer-inline') $Res call({Object? chain = null,Object? list = null,Object? label = null,}) {
  return _then(Setting_First(
chain: null == chain ? _self.chain : chain // ignore: cast_nullable_to_non_nullable
as String,list: null == list ? _self.list : list // ignore: cast_nullable_to_non_nullable
as EndpointList,label: null == label ? _self.label : label // ignore: cast_nullable_to_non_nullable
as String,
  ));
}


}

/// @nodoc


class Setting_IdleLock extends Setting {
  const Setting_IdleLock(this.field0): super._();
  

 final  BigInt field0;

/// Create a copy of Setting
/// with the given fields replaced by the non-null parameter values.
@JsonKey(includeFromJson: false, includeToJson: false)
@pragma('vm:prefer-inline')
$Setting_IdleLockCopyWith<Setting_IdleLock> get copyWith => _$Setting_IdleLockCopyWithImpl<Setting_IdleLock>(this, _$identity);



@override
bool operator ==(Object other) {
    return identical(this, other) || (other.runtimeType == runtimeType&&other is Setting_IdleLock&&(identical(other.field0, field0) || other.field0 == field0));
}


@override
int get hashCode {
    return Object.hash(runtimeType,field0);
}

@override
String toString() {
    return 'Setting.idleLock(field0: $field0)';
}


}

/// @nodoc
abstract mixin class $Setting_IdleLockCopyWith<$Res> implements $SettingCopyWith<$Res> {
  factory $Setting_IdleLockCopyWith(Setting_IdleLock value, $Res Function(Setting_IdleLock) _then) = _$Setting_IdleLockCopyWithImpl;
@useResult
$Res call({
 BigInt field0
});




}
/// @nodoc
class _$Setting_IdleLockCopyWithImpl<$Res>
    implements $Setting_IdleLockCopyWith<$Res> {
  _$Setting_IdleLockCopyWithImpl(this._self, this._then);

  final Setting_IdleLock _self;
  final $Res Function(Setting_IdleLock) _then;

/// Create a copy of Setting
/// with the given fields replaced by the non-null parameter values.
@pragma('vm:prefer-inline') $Res call({Object? field0 = null,}) {
  return _then(Setting_IdleLock(
null == field0 ? _self.field0 : field0 // ignore: cast_nullable_to_non_nullable
as BigInt,
  ));
}


}

/// @nodoc


class Setting_Clipboard extends Setting {
  const Setting_Clipboard(): super._();
  






@override
bool operator ==(Object other) {
    return identical(this, other) || (other.runtimeType == runtimeType&&other is Setting_Clipboard);
}


@override
int get hashCode => runtimeType.hashCode;

@override
String toString() {
    return 'Setting.clipboard()';
}


}




// dart format on
