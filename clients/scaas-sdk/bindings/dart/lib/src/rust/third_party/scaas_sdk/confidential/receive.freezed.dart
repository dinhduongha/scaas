// GENERATED CODE - DO NOT MODIFY BY HAND
// coverage:ignore-file
// ignore_for_file: type=lint, type=warning, deprecated_member_use, deprecated_member_use_from_same_package
// ignore_for_file: unused_element, deprecated_member_use, deprecated_member_use_from_same_package, use_function_type_syntax_for_parameters, unnecessary_const, avoid_init_to_null, invalid_override_different_default_values_named, prefer_expression_function_bodies, annotate_overrides, invalid_annotation_target, unnecessary_question_mark

part of 'receive.dart';

// **************************************************************************
// FreezedGenerator
// **************************************************************************

// GENERATED CODE - DO NOT MODIFY BY HAND
// dart format off
T _$identity<T>(T value) => value;
/// @nodoc
mixin _$AnonPayee {





@override
bool operator ==(Object other) {
    return identical(this, other) || (other.runtimeType == runtimeType&&other is AnonPayee);
}


@override
int get hashCode => runtimeType.hashCode;

@override
String toString() {
    return 'AnonPayee()';
}


}

/// @nodoc
class $AnonPayeeCopyWith<$Res>  {
$AnonPayeeCopyWith(AnonPayee _, $Res Function(AnonPayee) __);
}


/// Adds pattern-matching-related methods to [AnonPayee].
extension AnonPayeePatterns on AnonPayee {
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

@optionalTypeArgs TResult maybeMap<TResult extends Object?>({TResult Function( AnonPayee_Request value)?  request,TResult Function( AnonPayee_Published value)?  published,required TResult orElse(),}){
final _that = this;
switch (_that) {
case AnonPayee_Request() when request != null:
return request(_that);case AnonPayee_Published() when published != null:
return published(_that);case _:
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

@optionalTypeArgs TResult map<TResult extends Object?>({required TResult Function( AnonPayee_Request value)  request,required TResult Function( AnonPayee_Published value)  published,}){
final _that = this;
switch (_that) {
case AnonPayee_Request():
return request(_that);case AnonPayee_Published():
return published(_that);}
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

@optionalTypeArgs TResult? mapOrNull<TResult extends Object?>({TResult? Function( AnonPayee_Request value)?  request,TResult? Function( AnonPayee_Published value)?  published,}){
final _that = this;
switch (_that) {
case AnonPayee_Request() when request != null:
return request(_that);case AnonPayee_Published() when published != null:
return published(_that);case _:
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

@optionalTypeArgs TResult maybeWhen<TResult extends Object?>({TResult Function( String request)?  request,TResult Function( String ua)?  published,required TResult orElse(),}) {final _that = this;
switch (_that) {
case AnonPayee_Request() when request != null:
return request(_that.request);case AnonPayee_Published() when published != null:
return published(_that.ua);case _:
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

@optionalTypeArgs TResult when<TResult extends Object?>({required TResult Function( String request)  request,required TResult Function( String ua)  published,}) {final _that = this;
switch (_that) {
case AnonPayee_Request():
return request(_that.request);case AnonPayee_Published():
return published(_that.ua);}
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

@optionalTypeArgs TResult? whenOrNull<TResult extends Object?>({TResult? Function( String request)?  request,TResult? Function( String ua)?  published,}) {final _that = this;
switch (_that) {
case AnonPayee_Request() when request != null:
return request(_that.request);case AnonPayee_Published() when published != null:
return published(_that.ua);case _:
  return null;

}
}

}

/// @nodoc


class AnonPayee_Request extends AnonPayee {
  const AnonPayee_Request({required this.request}): super._();
  

 final  String request;

/// Create a copy of AnonPayee
/// with the given fields replaced by the non-null parameter values.
@JsonKey(includeFromJson: false, includeToJson: false)
@pragma('vm:prefer-inline')
$AnonPayee_RequestCopyWith<AnonPayee_Request> get copyWith => _$AnonPayee_RequestCopyWithImpl<AnonPayee_Request>(this, _$identity);



@override
bool operator ==(Object other) {
    return identical(this, other) || (other.runtimeType == runtimeType&&other is AnonPayee_Request&&(identical(other.request, request) || other.request == request));
}


@override
int get hashCode {
    return Object.hash(runtimeType,request);
}

@override
String toString() {
    return 'AnonPayee.request(request: $request)';
}


}

/// @nodoc
abstract mixin class $AnonPayee_RequestCopyWith<$Res> implements $AnonPayeeCopyWith<$Res> {
  factory $AnonPayee_RequestCopyWith(AnonPayee_Request value, $Res Function(AnonPayee_Request) _then) = _$AnonPayee_RequestCopyWithImpl;
@useResult
$Res call({
 String request
});




}
/// @nodoc
class _$AnonPayee_RequestCopyWithImpl<$Res>
    implements $AnonPayee_RequestCopyWith<$Res> {
  _$AnonPayee_RequestCopyWithImpl(this._self, this._then);

  final AnonPayee_Request _self;
  final $Res Function(AnonPayee_Request) _then;

/// Create a copy of AnonPayee
/// with the given fields replaced by the non-null parameter values.
@pragma('vm:prefer-inline') $Res call({Object? request = null,}) {
  return _then(AnonPayee_Request(
request: null == request ? _self.request : request // ignore: cast_nullable_to_non_nullable
as String,
  ));
}


}

/// @nodoc


class AnonPayee_Published extends AnonPayee {
  const AnonPayee_Published({required this.ua}): super._();
  

 final  String ua;

/// Create a copy of AnonPayee
/// with the given fields replaced by the non-null parameter values.
@JsonKey(includeFromJson: false, includeToJson: false)
@pragma('vm:prefer-inline')
$AnonPayee_PublishedCopyWith<AnonPayee_Published> get copyWith => _$AnonPayee_PublishedCopyWithImpl<AnonPayee_Published>(this, _$identity);



@override
bool operator ==(Object other) {
    return identical(this, other) || (other.runtimeType == runtimeType&&other is AnonPayee_Published&&(identical(other.ua, ua) || other.ua == ua));
}


@override
int get hashCode {
    return Object.hash(runtimeType,ua);
}

@override
String toString() {
    return 'AnonPayee.published(ua: $ua)';
}


}

/// @nodoc
abstract mixin class $AnonPayee_PublishedCopyWith<$Res> implements $AnonPayeeCopyWith<$Res> {
  factory $AnonPayee_PublishedCopyWith(AnonPayee_Published value, $Res Function(AnonPayee_Published) _then) = _$AnonPayee_PublishedCopyWithImpl;
@useResult
$Res call({
 String ua
});




}
/// @nodoc
class _$AnonPayee_PublishedCopyWithImpl<$Res>
    implements $AnonPayee_PublishedCopyWith<$Res> {
  _$AnonPayee_PublishedCopyWithImpl(this._self, this._then);

  final AnonPayee_Published _self;
  final $Res Function(AnonPayee_Published) _then;

/// Create a copy of AnonPayee
/// with the given fields replaced by the non-null parameter values.
@pragma('vm:prefer-inline') $Res call({Object? ua = null,}) {
  return _then(AnonPayee_Published(
ua: null == ua ? _self.ua : ua // ignore: cast_nullable_to_non_nullable
as String,
  ));
}


}

/// @nodoc
mixin _$AnonReceiveStep {

 BigInt get version;
/// Create a copy of AnonReceiveStep
/// with the given fields replaced by the non-null parameter values.
@JsonKey(includeFromJson: false, includeToJson: false)
@pragma('vm:prefer-inline')
$AnonReceiveStepCopyWith<AnonReceiveStep> get copyWith => _$AnonReceiveStepCopyWithImpl<AnonReceiveStep>(this as AnonReceiveStep, _$identity);



@override
bool operator ==(Object other) {
  final _this = this as AnonReceiveStep;
  return identical(this, other) || (other.runtimeType == runtimeType&&other is AnonReceiveStep&&(identical(other.version, _this.version) || other.version == _this.version));
}


@override
int get hashCode {
  final _this = this as AnonReceiveStep;
  return Object.hash(runtimeType,_this.version);
}

@override
String toString() {
  final _this = this as AnonReceiveStep;
  return 'AnonReceiveStep(version: ${_this.version})';
}


}

/// @nodoc
abstract mixin class $AnonReceiveStepCopyWith<$Res>  {
  factory $AnonReceiveStepCopyWith(AnonReceiveStep value, $Res Function(AnonReceiveStep) _then) = _$AnonReceiveStepCopyWithImpl;
@useResult
$Res call({
 BigInt version
});




}
/// @nodoc
class _$AnonReceiveStepCopyWithImpl<$Res>
    implements $AnonReceiveStepCopyWith<$Res> {
  _$AnonReceiveStepCopyWithImpl(this._self, this._then);

  final AnonReceiveStep _self;
  final $Res Function(AnonReceiveStep) _then;

/// Create a copy of AnonReceiveStep
/// with the given fields replaced by the non-null parameter values.
@pragma('vm:prefer-inline') @override $Res call({Object? version = null,}) {
  return _then(_self.copyWith(
version: null == version ? _self.version : version // ignore: cast_nullable_to_non_nullable
as BigInt,
  ));
}

}


/// Adds pattern-matching-related methods to [AnonReceiveStep].
extension AnonReceiveStepPatterns on AnonReceiveStep {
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

@optionalTypeArgs TResult maybeMap<TResult extends Object?>({TResult Function( AnonReceiveStep_PublishKem value)?  publishKem,TResult Function( AnonReceiveStep_Request value)?  request,TResult Function( AnonReceiveStep_PublishRequest value)?  publishRequest,required TResult orElse(),}){
final _that = this;
switch (_that) {
case AnonReceiveStep_PublishKem() when publishKem != null:
return publishKem(_that);case AnonReceiveStep_Request() when request != null:
return request(_that);case AnonReceiveStep_PublishRequest() when publishRequest != null:
return publishRequest(_that);case _:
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

@optionalTypeArgs TResult map<TResult extends Object?>({required TResult Function( AnonReceiveStep_PublishKem value)  publishKem,required TResult Function( AnonReceiveStep_Request value)  request,required TResult Function( AnonReceiveStep_PublishRequest value)  publishRequest,}){
final _that = this;
switch (_that) {
case AnonReceiveStep_PublishKem():
return publishKem(_that);case AnonReceiveStep_Request():
return request(_that);case AnonReceiveStep_PublishRequest():
return publishRequest(_that);}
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

@optionalTypeArgs TResult? mapOrNull<TResult extends Object?>({TResult? Function( AnonReceiveStep_PublishKem value)?  publishKem,TResult? Function( AnonReceiveStep_Request value)?  request,TResult? Function( AnonReceiveStep_PublishRequest value)?  publishRequest,}){
final _that = this;
switch (_that) {
case AnonReceiveStep_PublishKem() when publishKem != null:
return publishKem(_that);case AnonReceiveStep_Request() when request != null:
return request(_that);case AnonReceiveStep_PublishRequest() when publishRequest != null:
return publishRequest(_that);case _:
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

@optionalTypeArgs TResult maybeWhen<TResult extends Object?>({TResult Function( BigInt version,  String kemPkHash)?  publishKem,TResult Function( BigInt version,  int k)?  request,TResult Function( BigInt version,  int k,  String kemPkHash)?  publishRequest,required TResult orElse(),}) {final _that = this;
switch (_that) {
case AnonReceiveStep_PublishKem() when publishKem != null:
return publishKem(_that.version,_that.kemPkHash);case AnonReceiveStep_Request() when request != null:
return request(_that.version,_that.k);case AnonReceiveStep_PublishRequest() when publishRequest != null:
return publishRequest(_that.version,_that.k,_that.kemPkHash);case _:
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

@optionalTypeArgs TResult when<TResult extends Object?>({required TResult Function( BigInt version,  String kemPkHash)  publishKem,required TResult Function( BigInt version,  int k)  request,required TResult Function( BigInt version,  int k,  String kemPkHash)  publishRequest,}) {final _that = this;
switch (_that) {
case AnonReceiveStep_PublishKem():
return publishKem(_that.version,_that.kemPkHash);case AnonReceiveStep_Request():
return request(_that.version,_that.k);case AnonReceiveStep_PublishRequest():
return publishRequest(_that.version,_that.k,_that.kemPkHash);}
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

@optionalTypeArgs TResult? whenOrNull<TResult extends Object?>({TResult? Function( BigInt version,  String kemPkHash)?  publishKem,TResult? Function( BigInt version,  int k)?  request,TResult? Function( BigInt version,  int k,  String kemPkHash)?  publishRequest,}) {final _that = this;
switch (_that) {
case AnonReceiveStep_PublishKem() when publishKem != null:
return publishKem(_that.version,_that.kemPkHash);case AnonReceiveStep_Request() when request != null:
return request(_that.version,_that.k);case AnonReceiveStep_PublishRequest() when publishRequest != null:
return publishRequest(_that.version,_that.k,_that.kemPkHash);case _:
  return null;

}
}

}

/// @nodoc


class AnonReceiveStep_PublishKem extends AnonReceiveStep {
  const AnonReceiveStep_PublishKem({required this.version, required this.kemPkHash}): super._();
  

@override final  BigInt version;
 final  String kemPkHash;

/// Create a copy of AnonReceiveStep
/// with the given fields replaced by the non-null parameter values.
@override @JsonKey(includeFromJson: false, includeToJson: false)
@pragma('vm:prefer-inline')
$AnonReceiveStep_PublishKemCopyWith<AnonReceiveStep_PublishKem> get copyWith => _$AnonReceiveStep_PublishKemCopyWithImpl<AnonReceiveStep_PublishKem>(this, _$identity);



@override
bool operator ==(Object other) {
    return identical(this, other) || (other.runtimeType == runtimeType&&other is AnonReceiveStep_PublishKem&&(identical(other.version, version) || other.version == version)&&(identical(other.kemPkHash, kemPkHash) || other.kemPkHash == kemPkHash));
}


@override
int get hashCode {
    return Object.hash(runtimeType,version,kemPkHash);
}

@override
String toString() {
    return 'AnonReceiveStep.publishKem(version: $version, kemPkHash: $kemPkHash)';
}


}

/// @nodoc
abstract mixin class $AnonReceiveStep_PublishKemCopyWith<$Res> implements $AnonReceiveStepCopyWith<$Res> {
  factory $AnonReceiveStep_PublishKemCopyWith(AnonReceiveStep_PublishKem value, $Res Function(AnonReceiveStep_PublishKem) _then) = _$AnonReceiveStep_PublishKemCopyWithImpl;
@override @useResult
$Res call({
 BigInt version, String kemPkHash
});




}
/// @nodoc
class _$AnonReceiveStep_PublishKemCopyWithImpl<$Res>
    implements $AnonReceiveStep_PublishKemCopyWith<$Res> {
  _$AnonReceiveStep_PublishKemCopyWithImpl(this._self, this._then);

  final AnonReceiveStep_PublishKem _self;
  final $Res Function(AnonReceiveStep_PublishKem) _then;

/// Create a copy of AnonReceiveStep
/// with the given fields replaced by the non-null parameter values.
@override @pragma('vm:prefer-inline') $Res call({Object? version = null,Object? kemPkHash = null,}) {
  return _then(AnonReceiveStep_PublishKem(
version: null == version ? _self.version : version // ignore: cast_nullable_to_non_nullable
as BigInt,kemPkHash: null == kemPkHash ? _self.kemPkHash : kemPkHash // ignore: cast_nullable_to_non_nullable
as String,
  ));
}


}

/// @nodoc


class AnonReceiveStep_Request extends AnonReceiveStep {
  const AnonReceiveStep_Request({required this.version, required this.k}): super._();
  

@override final  BigInt version;
 final  int k;

/// Create a copy of AnonReceiveStep
/// with the given fields replaced by the non-null parameter values.
@override @JsonKey(includeFromJson: false, includeToJson: false)
@pragma('vm:prefer-inline')
$AnonReceiveStep_RequestCopyWith<AnonReceiveStep_Request> get copyWith => _$AnonReceiveStep_RequestCopyWithImpl<AnonReceiveStep_Request>(this, _$identity);



@override
bool operator ==(Object other) {
    return identical(this, other) || (other.runtimeType == runtimeType&&other is AnonReceiveStep_Request&&(identical(other.version, version) || other.version == version)&&(identical(other.k, k) || other.k == k));
}


@override
int get hashCode {
    return Object.hash(runtimeType,version,k);
}

@override
String toString() {
    return 'AnonReceiveStep.request(version: $version, k: $k)';
}


}

/// @nodoc
abstract mixin class $AnonReceiveStep_RequestCopyWith<$Res> implements $AnonReceiveStepCopyWith<$Res> {
  factory $AnonReceiveStep_RequestCopyWith(AnonReceiveStep_Request value, $Res Function(AnonReceiveStep_Request) _then) = _$AnonReceiveStep_RequestCopyWithImpl;
@override @useResult
$Res call({
 BigInt version, int k
});




}
/// @nodoc
class _$AnonReceiveStep_RequestCopyWithImpl<$Res>
    implements $AnonReceiveStep_RequestCopyWith<$Res> {
  _$AnonReceiveStep_RequestCopyWithImpl(this._self, this._then);

  final AnonReceiveStep_Request _self;
  final $Res Function(AnonReceiveStep_Request) _then;

/// Create a copy of AnonReceiveStep
/// with the given fields replaced by the non-null parameter values.
@override @pragma('vm:prefer-inline') $Res call({Object? version = null,Object? k = null,}) {
  return _then(AnonReceiveStep_Request(
version: null == version ? _self.version : version // ignore: cast_nullable_to_non_nullable
as BigInt,k: null == k ? _self.k : k // ignore: cast_nullable_to_non_nullable
as int,
  ));
}


}

/// @nodoc


class AnonReceiveStep_PublishRequest extends AnonReceiveStep {
  const AnonReceiveStep_PublishRequest({required this.version, required this.k, required this.kemPkHash}): super._();
  

@override final  BigInt version;
 final  int k;
 final  String kemPkHash;

/// Create a copy of AnonReceiveStep
/// with the given fields replaced by the non-null parameter values.
@override @JsonKey(includeFromJson: false, includeToJson: false)
@pragma('vm:prefer-inline')
$AnonReceiveStep_PublishRequestCopyWith<AnonReceiveStep_PublishRequest> get copyWith => _$AnonReceiveStep_PublishRequestCopyWithImpl<AnonReceiveStep_PublishRequest>(this, _$identity);



@override
bool operator ==(Object other) {
    return identical(this, other) || (other.runtimeType == runtimeType&&other is AnonReceiveStep_PublishRequest&&(identical(other.version, version) || other.version == version)&&(identical(other.k, k) || other.k == k)&&(identical(other.kemPkHash, kemPkHash) || other.kemPkHash == kemPkHash));
}


@override
int get hashCode {
    return Object.hash(runtimeType,version,k,kemPkHash);
}

@override
String toString() {
    return 'AnonReceiveStep.publishRequest(version: $version, k: $k, kemPkHash: $kemPkHash)';
}


}

/// @nodoc
abstract mixin class $AnonReceiveStep_PublishRequestCopyWith<$Res> implements $AnonReceiveStepCopyWith<$Res> {
  factory $AnonReceiveStep_PublishRequestCopyWith(AnonReceiveStep_PublishRequest value, $Res Function(AnonReceiveStep_PublishRequest) _then) = _$AnonReceiveStep_PublishRequestCopyWithImpl;
@override @useResult
$Res call({
 BigInt version, int k, String kemPkHash
});




}
/// @nodoc
class _$AnonReceiveStep_PublishRequestCopyWithImpl<$Res>
    implements $AnonReceiveStep_PublishRequestCopyWith<$Res> {
  _$AnonReceiveStep_PublishRequestCopyWithImpl(this._self, this._then);

  final AnonReceiveStep_PublishRequest _self;
  final $Res Function(AnonReceiveStep_PublishRequest) _then;

/// Create a copy of AnonReceiveStep
/// with the given fields replaced by the non-null parameter values.
@override @pragma('vm:prefer-inline') $Res call({Object? version = null,Object? k = null,Object? kemPkHash = null,}) {
  return _then(AnonReceiveStep_PublishRequest(
version: null == version ? _self.version : version // ignore: cast_nullable_to_non_nullable
as BigInt,k: null == k ? _self.k : k // ignore: cast_nullable_to_non_nullable
as int,kemPkHash: null == kemPkHash ? _self.kemPkHash : kemPkHash // ignore: cast_nullable_to_non_nullable
as String,
  ));
}


}

/// @nodoc
mixin _$AnonReceiveTerm {





@override
bool operator ==(Object other) {
    return identical(this, other) || (other.runtimeType == runtimeType&&other is AnonReceiveTerm);
}


@override
int get hashCode => runtimeType.hashCode;

@override
String toString() {
    return 'AnonReceiveTerm()';
}


}

/// @nodoc
class $AnonReceiveTermCopyWith<$Res>  {
$AnonReceiveTermCopyWith(AnonReceiveTerm _, $Res Function(AnonReceiveTerm) __);
}


/// Adds pattern-matching-related methods to [AnonReceiveTerm].
extension AnonReceiveTermPatterns on AnonReceiveTerm {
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

@optionalTypeArgs TResult maybeMap<TResult extends Object?>({TResult Function( AnonReceiveTerm_Dedicated value)?  dedicated,TResult Function( AnonReceiveTerm_KeyUnnamed value)?  keyUnnamed,TResult Function( AnonReceiveTerm_AnyoneMayLand value)?  anyoneMayLand,TResult Function( AnonReceiveTerm_Notice value)?  notice,required TResult orElse(),}){
final _that = this;
switch (_that) {
case AnonReceiveTerm_Dedicated() when dedicated != null:
return dedicated(_that);case AnonReceiveTerm_KeyUnnamed() when keyUnnamed != null:
return keyUnnamed(_that);case AnonReceiveTerm_AnyoneMayLand() when anyoneMayLand != null:
return anyoneMayLand(_that);case AnonReceiveTerm_Notice() when notice != null:
return notice(_that);case _:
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

@optionalTypeArgs TResult map<TResult extends Object?>({required TResult Function( AnonReceiveTerm_Dedicated value)  dedicated,required TResult Function( AnonReceiveTerm_KeyUnnamed value)  keyUnnamed,required TResult Function( AnonReceiveTerm_AnyoneMayLand value)  anyoneMayLand,required TResult Function( AnonReceiveTerm_Notice value)  notice,}){
final _that = this;
switch (_that) {
case AnonReceiveTerm_Dedicated():
return dedicated(_that);case AnonReceiveTerm_KeyUnnamed():
return keyUnnamed(_that);case AnonReceiveTerm_AnyoneMayLand():
return anyoneMayLand(_that);case AnonReceiveTerm_Notice():
return notice(_that);}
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

@optionalTypeArgs TResult? mapOrNull<TResult extends Object?>({TResult? Function( AnonReceiveTerm_Dedicated value)?  dedicated,TResult? Function( AnonReceiveTerm_KeyUnnamed value)?  keyUnnamed,TResult? Function( AnonReceiveTerm_AnyoneMayLand value)?  anyoneMayLand,TResult? Function( AnonReceiveTerm_Notice value)?  notice,}){
final _that = this;
switch (_that) {
case AnonReceiveTerm_Dedicated() when dedicated != null:
return dedicated(_that);case AnonReceiveTerm_KeyUnnamed() when keyUnnamed != null:
return keyUnnamed(_that);case AnonReceiveTerm_AnyoneMayLand() when anyoneMayLand != null:
return anyoneMayLand(_that);case AnonReceiveTerm_Notice() when notice != null:
return notice(_that);case _:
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

@optionalTypeArgs TResult maybeWhen<TResult extends Object?>({TResult Function( BigInt version,  List<AnonDedication> tokens)?  dedicated,TResult Function()?  keyUnnamed,TResult Function()?  anyoneMayLand,TResult Function( AnonPaymentNotice field0)?  notice,required TResult orElse(),}) {final _that = this;
switch (_that) {
case AnonReceiveTerm_Dedicated() when dedicated != null:
return dedicated(_that.version,_that.tokens);case AnonReceiveTerm_KeyUnnamed() when keyUnnamed != null:
return keyUnnamed();case AnonReceiveTerm_AnyoneMayLand() when anyoneMayLand != null:
return anyoneMayLand();case AnonReceiveTerm_Notice() when notice != null:
return notice(_that.field0);case _:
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

@optionalTypeArgs TResult when<TResult extends Object?>({required TResult Function( BigInt version,  List<AnonDedication> tokens)  dedicated,required TResult Function()  keyUnnamed,required TResult Function()  anyoneMayLand,required TResult Function( AnonPaymentNotice field0)  notice,}) {final _that = this;
switch (_that) {
case AnonReceiveTerm_Dedicated():
return dedicated(_that.version,_that.tokens);case AnonReceiveTerm_KeyUnnamed():
return keyUnnamed();case AnonReceiveTerm_AnyoneMayLand():
return anyoneMayLand();case AnonReceiveTerm_Notice():
return notice(_that.field0);}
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

@optionalTypeArgs TResult? whenOrNull<TResult extends Object?>({TResult? Function( BigInt version,  List<AnonDedication> tokens)?  dedicated,TResult? Function()?  keyUnnamed,TResult? Function()?  anyoneMayLand,TResult? Function( AnonPaymentNotice field0)?  notice,}) {final _that = this;
switch (_that) {
case AnonReceiveTerm_Dedicated() when dedicated != null:
return dedicated(_that.version,_that.tokens);case AnonReceiveTerm_KeyUnnamed() when keyUnnamed != null:
return keyUnnamed();case AnonReceiveTerm_AnyoneMayLand() when anyoneMayLand != null:
return anyoneMayLand();case AnonReceiveTerm_Notice() when notice != null:
return notice(_that.field0);case _:
  return null;

}
}

}

/// @nodoc


class AnonReceiveTerm_Dedicated extends AnonReceiveTerm {
  const AnonReceiveTerm_Dedicated({required this.version, required  List<AnonDedication> tokens}): _tokens = tokens,super._();
  

 final  BigInt version;
 final  List<AnonDedication> _tokens;
 List<AnonDedication> get tokens {
  if (_tokens is EqualUnmodifiableListView) return _tokens;
  // ignore: implicit_dynamic_type
  return EqualUnmodifiableListView(_tokens);
}


/// Create a copy of AnonReceiveTerm
/// with the given fields replaced by the non-null parameter values.
@JsonKey(includeFromJson: false, includeToJson: false)
@pragma('vm:prefer-inline')
$AnonReceiveTerm_DedicatedCopyWith<AnonReceiveTerm_Dedicated> get copyWith => _$AnonReceiveTerm_DedicatedCopyWithImpl<AnonReceiveTerm_Dedicated>(this, _$identity);



@override
bool operator ==(Object other) {
    return identical(this, other) || (other.runtimeType == runtimeType&&other is AnonReceiveTerm_Dedicated&&(identical(other.version, version) || other.version == version)&&const DeepCollectionEquality().equals(other.tokens, _tokens));
}


@override
int get hashCode {
    return Object.hash(runtimeType,version,const DeepCollectionEquality().hash(_tokens));
}

@override
String toString() {
    return 'AnonReceiveTerm.dedicated(version: $version, tokens: $tokens)';
}


}

/// @nodoc
abstract mixin class $AnonReceiveTerm_DedicatedCopyWith<$Res> implements $AnonReceiveTermCopyWith<$Res> {
  factory $AnonReceiveTerm_DedicatedCopyWith(AnonReceiveTerm_Dedicated value, $Res Function(AnonReceiveTerm_Dedicated) _then) = _$AnonReceiveTerm_DedicatedCopyWithImpl;
@useResult
$Res call({
 BigInt version, List<AnonDedication> tokens
});




}
/// @nodoc
class _$AnonReceiveTerm_DedicatedCopyWithImpl<$Res>
    implements $AnonReceiveTerm_DedicatedCopyWith<$Res> {
  _$AnonReceiveTerm_DedicatedCopyWithImpl(this._self, this._then);

  final AnonReceiveTerm_Dedicated _self;
  final $Res Function(AnonReceiveTerm_Dedicated) _then;

/// Create a copy of AnonReceiveTerm
/// with the given fields replaced by the non-null parameter values.
@pragma('vm:prefer-inline') $Res call({Object? version = null,Object? tokens = null,}) {
  return _then(AnonReceiveTerm_Dedicated(
version: null == version ? _self.version : version // ignore: cast_nullable_to_non_nullable
as BigInt,tokens: null == tokens ? _self._tokens : tokens // ignore: cast_nullable_to_non_nullable
as List<AnonDedication>,
  ));
}


}

/// @nodoc


class AnonReceiveTerm_KeyUnnamed extends AnonReceiveTerm {
  const AnonReceiveTerm_KeyUnnamed(): super._();
  






@override
bool operator ==(Object other) {
    return identical(this, other) || (other.runtimeType == runtimeType&&other is AnonReceiveTerm_KeyUnnamed);
}


@override
int get hashCode => runtimeType.hashCode;

@override
String toString() {
    return 'AnonReceiveTerm.keyUnnamed()';
}


}




/// @nodoc


class AnonReceiveTerm_AnyoneMayLand extends AnonReceiveTerm {
  const AnonReceiveTerm_AnyoneMayLand(): super._();
  






@override
bool operator ==(Object other) {
    return identical(this, other) || (other.runtimeType == runtimeType&&other is AnonReceiveTerm_AnyoneMayLand);
}


@override
int get hashCode => runtimeType.hashCode;

@override
String toString() {
    return 'AnonReceiveTerm.anyoneMayLand()';
}


}




/// @nodoc


class AnonReceiveTerm_Notice extends AnonReceiveTerm {
  const AnonReceiveTerm_Notice(this.field0): super._();
  

 final  AnonPaymentNotice field0;

/// Create a copy of AnonReceiveTerm
/// with the given fields replaced by the non-null parameter values.
@JsonKey(includeFromJson: false, includeToJson: false)
@pragma('vm:prefer-inline')
$AnonReceiveTerm_NoticeCopyWith<AnonReceiveTerm_Notice> get copyWith => _$AnonReceiveTerm_NoticeCopyWithImpl<AnonReceiveTerm_Notice>(this, _$identity);



@override
bool operator ==(Object other) {
    return identical(this, other) || (other.runtimeType == runtimeType&&other is AnonReceiveTerm_Notice&&(identical(other.field0, field0) || other.field0 == field0));
}


@override
int get hashCode {
    return Object.hash(runtimeType,field0);
}

@override
String toString() {
    return 'AnonReceiveTerm.notice(field0: $field0)';
}


}

/// @nodoc
abstract mixin class $AnonReceiveTerm_NoticeCopyWith<$Res> implements $AnonReceiveTermCopyWith<$Res> {
  factory $AnonReceiveTerm_NoticeCopyWith(AnonReceiveTerm_Notice value, $Res Function(AnonReceiveTerm_Notice) _then) = _$AnonReceiveTerm_NoticeCopyWithImpl;
@useResult
$Res call({
 AnonPaymentNotice field0
});




}
/// @nodoc
class _$AnonReceiveTerm_NoticeCopyWithImpl<$Res>
    implements $AnonReceiveTerm_NoticeCopyWith<$Res> {
  _$AnonReceiveTerm_NoticeCopyWithImpl(this._self, this._then);

  final AnonReceiveTerm_Notice _self;
  final $Res Function(AnonReceiveTerm_Notice) _then;

/// Create a copy of AnonReceiveTerm
/// with the given fields replaced by the non-null parameter values.
@pragma('vm:prefer-inline') $Res call({Object? field0 = null,}) {
  return _then(AnonReceiveTerm_Notice(
null == field0 ? _self.field0 : field0 // ignore: cast_nullable_to_non_nullable
as AnonPaymentNotice,
  ));
}


}

// dart format on
